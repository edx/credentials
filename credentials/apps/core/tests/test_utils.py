"""Test core.utils."""

from unittest import mock
from urllib.parse import parse_qs, urlparse

import ddt
import jwt
from auth_backends.backends import EdXOAuth2
from django.test import TestCase
from django.urls import reverse

from credentials.apps.core.tests.factories import UserFactory
from credentials.apps.core.tests.mixins import SiteMixin
from credentials.apps.core.utils import update_full_name, update_is_active


def _lms_access_token(user, email_verified):
    """Build an access token like the LMS's. The LMS sets `email_verified` to its own `user.is_active`."""
    return jwt.encode(
        {
            "preferred_username": user.username,
            "email": user.email,
            "user_id": 123,
            "administrator": False,
            "superuser": False,
            "email_verified": email_verified,
        },
        "lms-secret",
        algorithm="HS256",
    )


class UtilsTests(TestCase):
    """Tests for the utility functions."""

    def setUp(self):
        super().setUp()
        self.user = UserFactory(full_name="Bart")

    def test_update_full_name_no_user(self):
        # Just test that we don't blow up
        update_full_name(mock.MagicMock(), {})

    def test_update_full_name_no_full_name(self):
        # Just test that we don't blow up
        update_full_name(mock.MagicMock(), {}, self.user)

    def test_update_full_name_happy_path(self):
        strategy = mock.MagicMock()
        update_full_name(strategy, {"full_name": "Bort"}, self.user)
        self.assertEqual(self.user.full_name, "Bort")
        self.assertTrue(strategy.storage.user.changed.called)


@ddt.ddt
class UpdateIsActiveTests(TestCase):
    """Tests for the update_is_active pipeline step."""

    def setUp(self):
        super().setUp()
        self.user = UserFactory(is_active=False)
        self.strategy = mock.MagicMock()

    def test_activates_when_lms_account_is_active(self):
        response = {"access_token": _lms_access_token(self.user, email_verified=True)}
        update_is_active(self.strategy, user=self.user, response=response)
        self.assertTrue(self.user.is_active)
        self.strategy.storage.user.changed.assert_called_once_with(self.user)

    @ddt.data(False, None)
    def test_stays_inactive_when_lms_account_is_not_active(self, email_verified):
        response = {"access_token": _lms_access_token(self.user, email_verified=email_verified)}
        update_is_active(self.strategy, user=self.user, response=response)
        self.assertFalse(self.user.is_active)
        self.strategy.storage.user.changed.assert_not_called()

    def test_claim_missing(self):
        token = jwt.encode({"preferred_username": self.user.username}, "lms-secret", algorithm="HS256")
        update_is_active(self.strategy, user=self.user, response={"access_token": token})
        self.assertFalse(self.user.is_active)
        self.strategy.storage.user.changed.assert_not_called()

    @ddt.data(None, {}, {"access_token": ""}, {"access_token": "not-a-jwt"})
    def test_no_usable_token(self, response):
        update_is_active(self.strategy, user=self.user, response=response)
        self.assertFalse(self.user.is_active)
        self.strategy.storage.user.changed.assert_not_called()

    def test_active_user_is_left_alone(self):
        self.user.is_active = True
        response = {"access_token": _lms_access_token(self.user, email_verified=False)}
        update_is_active(self.strategy, user=self.user, response=response)
        self.assertTrue(self.user.is_active)
        self.strategy.storage.user.changed.assert_not_called()

    def test_no_user(self):
        # Just test that we don't blow up
        update_is_active(self.strategy, user=None, response={})


@ddt.ddt
class LoginPipelineTests(SiteMixin, TestCase):
    """
    Run the real SSO login flow for a user that is inactive in Credentials.

    Before update_is_active, social-auth sent these users back to LOGIN_URL, which restarted the login (a redirect
    loop), even when their LMS account was active.
    """

    next_url = "/records/"

    def setUp(self):
        super().setUp()
        self.user = UserFactory(is_active=False)

    def _sso_login(self, email_verified):
        begin = self.client.get(reverse("social:begin", args=["edx-oauth2"]), {"next": self.next_url})
        state = parse_qs(urlparse(begin["Location"]).query)["state"][0]
        token_response = {
            "access_token": _lms_access_token(self.user, email_verified=email_verified),
            "token_type": "JWT",
            "expires_in": 3600,
        }
        with mock.patch.object(EdXOAuth2, "request_access_token", return_value=token_response):
            return self.client.get(reverse("social:complete", args=["edx-oauth2"]), {"code": "abc", "state": state})

    def test_active_lms_user_is_logged_in(self):
        response = self._sso_login(email_verified=True)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], self.next_url)
        self.user.refresh_from_db()
        self.assertTrue(self.user.is_active)
        self.assertEqual(int(self.client.session["_auth_user_id"]), self.user.id)

    def test_inactive_lms_user_is_not_logged_in(self):
        response = self._sso_login(email_verified=False)

        self.assertEqual(response.status_code, 302)
        # Back to the login page, which starts the SSO again: the redirect loop.
        self.assertEqual(response["Location"], f"/login/?next={self.next_url}")
        self.user.refresh_from_db()
        self.assertFalse(self.user.is_active)
        self.assertNotIn("_auth_user_id", self.client.session)
