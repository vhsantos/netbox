from datetime import timedelta

from django.test import TestCase, override_settings
from django.utils import timezone

from users.forms import UserTokenForm
from users.models import Token
from utilities.testing import create_test_user


class UserTokenFormTestCase(TestCase):

    @classmethod
    def setUpTestData(cls):
        cls.user = create_test_user('User 1')

    @override_settings(API_TOKEN_MAX_LIFETIME=None, API_TOKEN_DEFAULT_LIFETIME=None)
    def test_no_expiration_policy(self):
        form = UserTokenForm()
        self.assertNotIn('expires', form.initial)
        self.assertFalse(form.fields['expires'].required)

    @override_settings(API_TOKEN_MAX_LIFETIME=None, API_TOKEN_DEFAULT_LIFETIME=30)
    def test_default_expiration_prefilled(self):
        form = UserTokenForm()
        self.assertLessEqual(form.initial['expires'], timezone.now() + timedelta(days=30))
        self.assertFalse(form.fields['expires'].required)

    @override_settings(API_TOKEN_MAX_LIFETIME=90, API_TOKEN_DEFAULT_LIFETIME=None)
    def test_max_lifetime_required_on_create(self):
        form = UserTokenForm()
        self.assertLessEqual(form.initial['expires'], timezone.now() + timedelta(days=90))
        self.assertTrue(form.fields['expires'].required)

    @override_settings(API_TOKEN_MAX_LIFETIME=90)
    def test_max_lifetime_not_required_on_edit(self):
        # Tokens that predate the policy must stay editable without forcing an expiration
        token = Token.objects.create(user=self.user)
        form = UserTokenForm(instance=token)
        self.assertFalse(form.fields['expires'].required)
