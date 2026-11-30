"""口令校验切换与分端接续的本地核对。"""
import json
import unittest
from pathlib import Path

from access_transition import (
    ADOPTED, ALLOWED, COMPLETED, DENIED, MISMATCH, NOT_ADOPTED, PENDING_SYNC,
    PROFILE_UNSUPPORTED, RELOGIN_REQUIRED, STALE, SUPERSEDED, Transition,
)

RECORDS = Path(__file__).parent / 'records'
OLD = 'sample-password-f1'
NEW = 'sample-password-next'


class BaseCase(unittest.TestCase):
    def setUp(self):
        self.t = Transition.from_directory(RECORDS)

    def login(self, password=OLD, terminal='desk', now=10, account='account-f1'):
        return self.t.authenticate(account, password, terminal, now)


class SampleTests(BaseCase):
    def test_samples_match_both_profiles(self):
        self.assertEqual(self.t.account_profile('account-f1'), 'profile-low')
        self.assertEqual(self.t.account_profile('account-f2'), 'profile-high')
        self.assertEqual(self.login().generation, 4)
        # account-f2 尚未被任何终端观察到，暂停登录而不是猜测其当前记录。
        self.assertEqual(
            self.t.authenticate('account-f2', 'sample-password-f2', 'desk', 10).reason, STALE)

    def test_second_account_sample_after_observation(self):
        directory = Path(__file__).parent / 'records'
        accounts = json.loads((directory / 'accounts.json').read_text(encoding='utf-8'))
        terminals = json.loads((directory / 'terminals.json').read_text(encoding='utf-8'))
        sessions = json.loads((directory / 'sessions.json').read_text(encoding='utf-8'))
        terminals[0]['generations']['account-f2'] = 1
        t = Transition(
            accounts=[record for record in accounts if 'person' in record],
            profiles=[record for record in accounts if 'algorithm' in record],
            terminals=terminals,
            sessions=[record for record in sessions if 'action' not in record],
            signatures=[record for record in sessions if 'action' in record],
        )
        self.assertEqual(
            t.authenticate('account-f2', 'sample-password-f2', 'desk', 10).generation, 1)
        self.assertEqual(
            t.authenticate('account-f2', 'sample-password-f1', 'desk', 10).reason, MISMATCH)

    def test_wrong_password_is_refused(self):
        self.assertEqual(self.login('not-the-password').reason, MISMATCH)

    def test_same_display_name_is_not_a_merge(self):
        self.assertEqual(self.t.account_person('account-f1'), 'f1')
        self.assertEqual(self.t.account_person('account-f2'), 'f2')
        self.assertEqual(self.t.person_accounts('f1'), ('account-f1',))
        self.assertEqual(self.t.person_accounts('f2'), ('account-f2',))
        # 在 desk 观察 account-f2 后，它与 account-f1 仍是两份独立档案。
        self.t._terminals['desk'].generations['account-f2'] = 1
        self.assertEqual(self.t.authenticate(
            'account-f2', 'sample-password-f2', 'desk', 10).generation, 1)
        self.assertEqual(self.t.person_accounts('f1'), ('account-f1',))
        self.assertEqual(self.t.person_accounts('f2'), ('account-f2',))

    def test_unknown_account(self):
        self.assertEqual(self.t.authenticate('account-missing', OLD, 'desk', 10).reason,
                         'unknown-account')


class UpgradeTests(BaseCase):
    def test_upgrade_requires_current_password(self):
        outcome = self.t.upgrade('account-f1', 'wrong', 'desk', 10)
        self.assertEqual(outcome.status, MISMATCH)
        self.assertEqual(self.t.account_generation('account-f1'), 4)

    def test_upgrade_uses_stronger_profile_and_new_verifier(self):
        outcome = self.t.upgrade('account-f1', OLD, 'desk', 10)
        self.assertEqual(outcome.status, ADOPTED)
        self.assertEqual(outcome.from_generation, 4)
        self.assertEqual(outcome.to_generation, 5)
        self.assertEqual(self.t.account_profile('account-f1'), 'profile-high')
        self.assertEqual(self.login(now=11).generation, 5)

    def test_branch_without_new_profile_cannot_upgrade(self):
        self.assertEqual(self.login(terminal='branch-a').generation, 4)
        outcome = self.t.upgrade('account-f1', OLD, 'branch-a', 10)
        self.assertEqual(outcome.status, NOT_ADOPTED)
        self.assertEqual(self.t.account_generation('account-f1'), 4)

    def test_upgrade_available_after_profile_configuration_arrives(self):
        self.assertEqual(self.t.upgrade('account-f1', OLD, 'branch-a', 10).status, NOT_ADOPTED)
        self.assertTrue(self.t.deliver_profile('branch-a', 'profile-high', 12))
        self.assertFalse(self.t.deliver_profile('branch-a', 'profile-high', 13))
        outcome = self.t.upgrade('account-f1', OLD, 'branch-a', 14)
        self.assertEqual(outcome.status, ADOPTED)
        self.assertEqual(self.t.account_profile('account-f1'), 'profile-high')

    def test_delayed_upgrade_cannot_overwrite_new_password_change(self):
        ticket = self.t.begin_upgrade('account-f1', OLD, 'desk', 10)
        changed = self.t.change_password('account-f1', OLD, NEW, 'branch-b', 11)
        self.assertEqual(changed.advanced_to, 5)
        late = self.t.complete_upgrade(ticket, 12)
        self.assertEqual(late.status, SUPERSEDED)
        self.assertEqual(self.t.account_generation('account-f1'), 5)
        self.assertEqual(self.t.account_profile('account-f1'), 'profile-low')
        self.assertEqual(self.t.authenticate('account-f1', NEW, 'branch-b', 13).generation, 5)
        self.assertEqual(self.t.authenticate('account-f1', OLD, 'branch-b', 13).reason, MISMATCH)
        # 未签收新记录的一端暂停新登录。
        self.assertEqual(self.login(NEW, now=13).reason, STALE)

    def test_change_password_requires_old_password(self):
        self.assertEqual(self.t.change_password('account-f1', 'wrong', NEW, 'desk', 10).outcome,
                         MISMATCH)
        self.assertEqual(self.t.account_generation('account-f1'), 4)

    def test_change_password_refused_after_another_change(self):
        self.assertEqual(self.t.change_password('account-f1', OLD, NEW, 'desk', 10).advanced_to, 5)
        self.assertEqual(self.t.change_password('account-f1', OLD, 'third', 'desk', 11).outcome,
                         MISMATCH)
        self.assertEqual(self.t.account_generation('account-f1'), 5)


class SyncTests(BaseCase):
    def test_pending_login_paused_until_receipt(self):
        self.t.change_password('account-f1', OLD, NEW, 'desk', 10)
        self.assertEqual(self.login(OLD, terminal='branch-b', now=11).reason, STALE)
        self.assertEqual(self.login(NEW, terminal='branch-b', now=11).reason, STALE)
        self.assertIn('branch-b', self.t.pending_migration_terminals('account-f1'))
        self.assertTrue(self.t.acknowledge('branch-b', 'account-f1', 5))
        self.assertEqual(self.login(NEW, terminal='branch-b', now=12).generation, 5)
        self.assertEqual(self.login(OLD, terminal='branch-b', now=12).reason, MISMATCH)

    def test_receipt_only_covers_its_own_terminal(self):
        self.t.change_password('account-f1', OLD, NEW, 'desk', 10)
        self.assertTrue(self.t.acknowledge('branch-b', 'account-f1', 5))
        self.assertIn('branch-a', self.t.pending_migration_terminals('account-f1'))
        self.assertEqual(self.login(NEW, terminal='branch-a', now=11).reason, STALE)
        self.assertEqual(self.login(NEW, terminal='branch-b', now=11).generation, 5)
        self.assertEqual(self.login(NEW, terminal='desk', now=11).generation, 5)

    def test_new_profile_delivery_lets_branch_receive_and_continue(self):
        self.assertEqual(self.t.upgrade('account-f1', OLD, 'desk', 10).status, ADOPTED)
        self.assertFalse(self.t.acknowledge('branch-a', 'account-f1', 5))
        self.assertTrue(self.t.deliver_profile('branch-a', 'profile-high', 12))
        self.assertTrue(self.t.acknowledge('branch-a', 'account-f1', 5))
        self.assertEqual(self.t.pending_migration_terminals('account-f1'), ('branch-b',))
        self.assertTrue(self.t.acknowledge('branch-b', 'account-f1', 5))
        self.assertEqual(self.t.pending_migration_terminals('account-f1'), ())
        allowed = self.t.sign('branch-session', 20, OLD)
        self.assertEqual(allowed.outcome, ALLOWED)

    def test_receipts_are_scoped_to_each_terminal(self):
        self.t.change_password('account-f1', OLD, NEW, 'desk', 10)
        self.assertEqual([message['account'] for message in self.t.pending_receipts('branch-a')],
                         ['account-f1'])
        self.assertEqual([message['account'] for message in self.t.pending_receipts('branch-b')],
                         ['account-f1'])
        self.t.acknowledge('branch-a', 'account-f1', 5)
        self.assertEqual(self.t.pending_receipts('branch-a'), ())
        self.assertNotEqual(self.t.pending_receipts('branch-b'), ())

    def test_receipt_for_wrong_generation_is_rejected(self):
        self.t.change_password('account-f1', OLD, NEW, 'desk', 10)
        self.assertFalse(self.t.acknowledge('branch-b', 'account-f1', 4))
        self.assertEqual(self.login(NEW, terminal='branch-b', now=11).reason, STALE)

    def test_branch_without_profile_cannot_acknowledge_or_login(self):
        # branch-a 只持有 profile-low，办公室升级后它连回执都无法核对。
        self.assertEqual(self.t.upgrade('account-f1', OLD, 'desk', 10).status, ADOPTED)
        self.assertFalse(self.t.acknowledge('branch-a', 'account-f1', 5))
        self.assertEqual(self.t.authenticate('account-f1', NEW, 'branch-a', 11).reason,
                         PROFILE_UNSUPPORTED)
        self.assertIn('branch-a', self.t.pending_migration_terminals('account-f1'))
        self.assertTrue(self.t.acknowledge('branch-b', 'account-f1', 5))
        # 升级只换参数，口令仍是原来的合成口令。
        self.assertEqual(self.t.authenticate('account-f1', OLD, 'branch-b', 11).generation, 5)
        self.assertEqual(self.t.authenticate('account-f1', OLD, 'desk', 11).generation, 5)
        self.assertEqual(self.t.pending_migration_terminals('account-f1'), ('branch-a',))


class SessionTests(BaseCase):
    def setUp(self):
        super().setUp()
        self.t.change_password('account-f1', OLD, NEW, 'desk', 10)

    def test_ordinary_session_can_still_view_public_rota(self):
        self.assertEqual(self.t.request('branch-session', 'view', 20).outcome, ALLOWED)
        self.assertEqual(self.t.request('branch-session', 'view', 64).outcome, ALLOWED)
        self.assertEqual(self.t.request('branch-session', 'view', 65).outcome, DENIED)

    def test_sign_pending_sync_before_receipt(self):
        result = self.t.sign('branch-session', 20, NEW)
        self.assertEqual(result.outcome, PENDING_SYNC)
        self.assertEqual(result.state, PENDING_SYNC)

    def test_sign_requires_relogin_after_local_receipt(self):
        self.t.acknowledge('branch-a', 'account-f1', 5)
        result = self.t.sign('branch-session', 20, None)
        self.assertEqual(result.outcome, RELOGIN_REQUIRED)
        bad = self.t.sign('branch-session', 20, OLD)
        self.assertEqual(bad.outcome, MISMATCH)
        allowed = self.t.sign('branch-session', 20, NEW)
        self.assertEqual(allowed.outcome, ALLOWED)
        self.assertEqual(allowed.state, COMPLETED)

    def test_register_same_rules(self):
        self.t.acknowledge('branch-a', 'account-f1', 5)
        self.assertEqual(self.t.register('branch-session', 20, NEW).outcome, ALLOWED)


class ConfirmationTests(BaseCase):
    def setUp(self):
        super().setUp()
        self.t.change_password('account-f1', OLD, NEW, 'desk', 10)

    def test_previous_signature_is_kept(self):
        facts = {fact['id']: fact for fact in self.t.signed_facts()}
        self.assertEqual(facts['signed-a']['generation'], 4)
        self.assertEqual(facts['signed-a']['at'], 21)

    def test_pending_confirmation_lists_prechange_signature(self):
        pending = self.t.pending_confirmations()
        self.assertEqual([item['signature']['id'] for item in pending], ['signed-a'])
        self.assertEqual(pending[0]['state'], PENDING_SYNC)

    def test_confirmation_waits_for_sync(self):
        confirmation = self.t.confirm('signed-a', 'branch-a', 30)
        self.assertEqual(confirmation.state, PENDING_SYNC)
        self.assertEqual(len(self.t.pending_confirmations()), 1)

    def test_confirmation_completes_from_synced_terminal(self):
        self.assertEqual(self.t.confirm('signed-a', 'desk', 30).state, COMPLETED)
        self.assertEqual(self.t.pending_confirmations(), [])

    def test_confirmation_does_not_change_other_terminal_acceptance(self):
        self.t.acknowledge('branch-b', 'account-f1', 5)
        self.assertEqual(self.t.confirm('signed-a', 'desk', 30).state, COMPLETED)
        self.assertEqual(self.login(NEW, terminal='branch-a', now=31).reason, STALE)
        self.assertEqual(self.login(NEW, terminal='branch-b', now=31).generation, 5)


class AuditTests(BaseCase):
    def test_audit_reports_pending_ends_and_profile(self):
        self.t.change_password('account-f1', OLD, NEW, 'desk', 10)
        view = self.t.audit_view('account-f1')
        self.assertEqual(view.generation, 5)
        self.assertEqual(view.profile, 'profile-low')
        self.assertEqual(view.pending_terminals, ('branch-a', 'branch-b'))
        self.assertEqual(view.entries['continue'], ('desk',))

    def test_audit_hides_verifier_salt_and_password(self):
        self.t.change_password('account-f1', OLD, NEW, 'desk', 10)
        view = repr(self.t.audit_view('account-f1'))
        events = json.dumps(self.t.events(), ensure_ascii=False)
        record = json.loads((RECORDS / 'accounts.json').read_text(encoding='utf-8'))[0]
        for secret in (record['verifier_hex'], record['salt_hex'], OLD, NEW):
            self.assertNotIn(secret, view)
            self.assertNotIn(secret, events)

    def test_audit_updates_after_receipts(self):
        self.t.change_password('account-f1', OLD, NEW, 'desk', 10)
        self.t.acknowledge('branch-b', 'account-f1', 5)
        view = self.t.audit_view('account-f1')
        self.assertEqual(view.pending_terminals, ('branch-a',))
        self.assertEqual(view.entries['continue'], ('branch-b', 'desk'))


if __name__ == '__main__':
    unittest.main()
