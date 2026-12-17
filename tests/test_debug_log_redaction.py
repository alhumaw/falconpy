# test_debug_log_redaction.py
# Tests that secrets never reach the debug log while log sanitization is enabled [Issue 1534].
#
# These tests are fully mocked -- no live credentials and no network access. Requests either go to
# a closed local port or to a patched requests.request.
import json
import logging
import os
import sys
from unittest.mock import patch
import pytest
import requests
# Import our sibling src folder into the path
sys.path.append(os.path.abspath('src'))
# flake8: noqa=E402
from falconpy import CSPMRegistration, EventStreams, Hosts, SensorUpdatePolicy
from falconpy._util._functions import sanitize_dictionary

FAKE_TOKEN = "fake-access-token-1534"
FAKE_PRIVATE_KEY = "FAKE-PRIVATE-KEY-1534"
FAKE_PROXY_PASSWORD = "FAKE-PROXY-PASSWORD-1534"
CLOSED_PORT = "http://127.0.0.1:9"


@pytest.fixture
def debug_log(caplog):
    """Capture everything FalconPy writes to the debug log."""
    caplog.set_level(logging.DEBUG)
    return caplog


def json_response(payload: dict):
    """Build a 200 JSON response without touching the network."""
    def fake_request(*args, **kwargs):
        response = requests.Response()
        response.status_code = 200
        response.headers["Content-Type"] = "application/json"
        response._content = json.dumps(payload).encode()
        return response
    return fake_request


class TestIssueReproduction:
    """The two cases from the issue, run offline."""

    def test_private_key_in_request_body_is_not_logged(self, debug_log):
        falcon = CSPMRegistration(access_token=FAKE_TOKEN, base_url=CLOSED_PORT, debug=True)
        falcon.validate_gcp_service_account(client_email="a@b.c", project_id="p", private_key=FAKE_PRIVATE_KEY)
        assert "BODY:" in debug_log.text
        assert FAKE_PRIVATE_KEY not in debug_log.text
        assert FAKE_TOKEN not in debug_log.text

    def test_proxy_password_is_not_logged(self, debug_log):
        Hosts(access_token=FAKE_TOKEN, base_url=CLOSED_PORT, debug=True,
              proxy={"https": f"http://puser:{FAKE_PROXY_PASSWORD}@127.0.0.1:9"}).query_devices_by_filter()
        assert "Proxy dictionary" in debug_log.text
        assert FAKE_PROXY_PASSWORD not in debug_log.text


class TestRedactionDepth:
    """Redaction must not depend on a key sitting at a fixed depth."""

    @pytest.mark.parametrize("key", ["token", "access_token", "client_secret", "private_key", "password"])
    def test_secret_key_nested_in_a_list_is_redacted(self, key):
        cleaned = sanitize_dictionary({"body": {"resources": [{"item": [{key: "SECRET-VALUE"}]}]}})
        assert "SECRET-VALUE" not in json.dumps(cleaned)

    def test_pagination_cursors_stay_readable(self):
        dirty = {"body": {"meta": {"pagination": {"next_token": "CURSOR-1", "nextPageToken": "CURSOR-2"}}}}
        cleaned = sanitize_dictionary(dirty)
        assert cleaned["body"]["meta"]["pagination"] == {"next_token": "CURSOR-1", "nextPageToken": "CURSOR-2"}

    def test_secret_in_a_response_is_not_logged(self, debug_log):
        payload = {"resources": [{"device_id": "d", "uninstall_token": "FAKE-UNINSTALL-TOKEN"}]}
        with patch("requests.request", side_effect=json_response(payload)):
            SensorUpdatePolicy(access_token=FAKE_TOKEN, debug=True).reveal_uninstall_token(device_id="d")
        assert "RESULT:" in debug_log.text
        assert "FAKE-UNINSTALL-TOKEN" not in debug_log.text

    def test_nested_token_in_a_response_is_not_logged(self, debug_log):
        payload = {"resources": [{"dataFeedURL": "https://f", "sessionToken": {"token": "FAKE-STREAM-TOKEN"}}]}
        with patch("requests.request", side_effect=json_response(payload)):
            EventStreams(access_token=FAKE_TOKEN, debug=True).list_available_streams(app_id="a")
        assert "RESULT:" in debug_log.text
        assert "FAKE-STREAM-TOKEN" not in debug_log.text


class TestRedactionWorksOnACopy:
    """Redacting the log must not change what is sent or returned."""

    def test_sent_body_keeps_the_secret(self, debug_log):
        sent = {}

        def capture(method, url, **kwargs):
            sent.update(kwargs.get("json") or {})
            return json_response({"resources": []})()

        with patch("requests.request", side_effect=capture):
            CSPMRegistration(access_token=FAKE_TOKEN, debug=True).validate_gcp_service_account(
                client_email="a@b.c", project_id="p", private_key=FAKE_PRIVATE_KEY)
        assert sent["resources"][0]["private_key"] == FAKE_PRIVATE_KEY
        assert FAKE_PRIVATE_KEY not in debug_log.text

    def test_returned_result_keeps_the_secret(self, debug_log):
        payload = {"resources": [{"device_id": "d", "uninstall_token": "FAKE-UNINSTALL-TOKEN"}]}
        with patch("requests.request", side_effect=json_response(payload)):
            result = SensorUpdatePolicy(access_token=FAKE_TOKEN, debug=True).reveal_uninstall_token(device_id="d")
        assert result["body"]["resources"][0]["uninstall_token"] == "FAKE-UNINSTALL-TOKEN"

    def test_proxy_used_for_requests_keeps_its_credentials(self):
        proxy = {"https": f"http://puser:{FAKE_PROXY_PASSWORD}@127.0.0.1:9"}
        hosts = Hosts(access_token=FAKE_TOKEN, debug=True, proxy=proxy)
        assert hosts.proxy["https"] == f"http://puser:{FAKE_PROXY_PASSWORD}@127.0.0.1:9"


class TestExactKeyList:
    """Only the listed secret names are redacted, so the rest of a result stays readable."""

    def test_similar_names_are_not_redacted(self):
        dirty = {"body": {"resources": [{"private_key_id": "kid", "reset_password": True, "token_type": "bearer",
                                         "tokens_used": 12, "password_policy": "default"}]}}
        assert sanitize_dictionary(dirty)["body"]["resources"][0] == dirty["body"]["resources"][0]

    def test_names_are_matched_without_case(self):
        cleaned = sanitize_dictionary({"body": {"resources": [{"Password": "SECRET-VALUE", "authToken": "SECRET-VALUE"}]}})
        assert "SECRET-VALUE" not in json.dumps(cleaned)

    def test_non_string_secret_is_redacted(self):
        assert sanitize_dictionary({"resources": [{"password": 123456}]})["resources"][0]["password"] == "REDACTED"

    def test_quick_scan_pro_file_password_header_is_redacted(self):
        cleaned = sanitize_dictionary({"X-File-Password": "SECRET-VALUE", "Content-Type": "application/json"})
        assert cleaned == {"X-File-Password": "REDACTED", "Content-Type": "application/json"}

    def test_identifiers_are_redacted_only_at_the_top_and_under_body(self):
        dirty = {"client_id": "id-1", "body": {"member_cid": "cid-1", "resources": [{"client_id": "id-2"}]}}
        cleaned = sanitize_dictionary(dirty)
        assert cleaned["client_id"] == "REDACTED"
        assert cleaned["body"]["member_cid"] == "REDACTED"
        assert cleaned["body"]["resources"][0]["client_id"] == "id-2"


class TestOnePassCopy:
    """Sanitizing copies while it redacts, so the caller's data is never changed."""

    def test_input_is_not_changed(self):
        dirty = {"Authorization": "Bearer real", "body": {"token": "real", "resources": [{"password": "real"}] * 5}}
        before = json.dumps(dirty)
        cleaned = sanitize_dictionary(dirty, record_max=2)
        assert json.dumps(dirty) == before
        assert cleaned["Authorization"] == "Bearer REDACTED"
        assert len(cleaned["body"]["resources"]) == 2
