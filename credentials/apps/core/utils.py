"""Core utils."""

import logging

import jwt

logger = logging.getLogger(__name__)


# This function is used by our oauth2 authorization pipeline. See settings/base.py
def update_full_name(strategy, details, user=None, *_args, **_kwargs):  # pylint: disable=keyword-arg-before-vararg
    """Update the user's full name using data from provider."""
    if user:
        full_name = details.get("full_name")

        if full_name and user.full_name != full_name:
            user.full_name = full_name
            strategy.storage.user.changed(user)


def update_lms_user_id(strategy, details, user=None, *_args, **_kwargs):  # pylint: disable=keyword-arg-before-vararg
    if user:
        user_id = details.get("user_id")

        if user_id and user.lms_user_id != user_id:
            user.lms_user_id = user_id
            strategy.storage.user.changed(user)


def update_is_active(strategy, user=None, *_args, **kwargs):  # pylint: disable=keyword-arg-before-vararg
    """
    Activate an inactive user whose LMS account is active.

    A user can be created inactive from an LMS certificate event, sent before the learner activated their LMS account.
    Nothing else updates is_active, so social-auth keeps sending them back to the login page. The LMS puts its
    is_active value in the access token's `email_verified` claim. Like make_is_active_match_platform, this only goes
    from inactive to active.
    """
    if not user or user.is_active:
        return

    access_token = (kwargs.get("response") or {}).get("access_token")
    if not access_token:
        return

    try:
        # The token came straight from the LMS token endpoint. edx-auth-backends reads its other claims the same way.
        claims = jwt.decode(access_token, algorithms=["HS256"], options={"verify_signature": False})
    except jwt.InvalidTokenError:
        logger.warning(f"Could not decode the access token to check is_active for user [{user.id}]")
        return

    if claims.get("email_verified") is True:
        user.is_active = True
        strategy.storage.user.changed(user)
        logger.info(f"Activated user [{user.id}] with lms_user_id [{user.lms_user_id}]: the LMS account is active")


def _choices(*values):
    """
    Helper for use with model field 'choices'.
    """
    return [(value,) * 2 for value in values]
