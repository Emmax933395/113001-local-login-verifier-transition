"""账号口令校验切换：已验证登录、分端同步、签认接续。

仅使用标准库与 ``records/`` 中的合成资料，时间均为同一业务时钟的相对分钟。

账号归属只看账号记录本身的 ``person`` 字段。终端资料里的 ``generations`` 按
账号编号记录；配置分开发放也不会把两个显示名相同的人员档案并成一个。

终端能否使用某一代校验参数，取决于它自己的 ``profiles``；终端能否核对某账号
的当前校验记录，取决于它是否已经观察到该账号的当前代（``generations``）。
观察不到的终端暂停该账号的新登录，但已经发放且尚有效的普通会话仍可查看公开
排班。
"""
import hashlib
import hmac
import json
import secrets
from pathlib import Path

AUTHENTICATED = 'authenticated'
MISMATCH = 'mismatch'
UNKNOWN_ACCOUNT = 'unknown-account'
UNKNOWN_TERMINAL = 'unknown-terminal'
PROFILE_UNSUPPORTED = 'profile-unsupported'
STALE = 'stale'
DENIED = 'denied'
ALLOWED = 'allowed'

PENDING_SYNC = 'pending-sync'
RELOGIN_REQUIRED = 'relogin-required'
COMPLETED = 'completed'

PENDING = 'pending'
ADOPTED = 'adopted'
SUPERSEDED = 'superseded'
NOT_ADOPTED = 'not-adopted'

# 只有这些事项需要再次核验当前口令才能办理。
REVERIFY_ACTIONS = frozenset({'sign', 'register'})
PUBLIC_ACTION = 'view'


class RecordError(ValueError):
    """来源记录未按约定填写。"""


class Authenticated:
    """已验证当前口令；``generation`` 是该口令对应的账号代。"""

    __slots__ = ('account', 'generation', 'profile')

    def __init__(self, account, generation, profile):
        self.account = account
        self.generation = generation
        self.profile = profile

    def __repr__(self):
        return f'Authenticated({self.account!r}, generation={self.generation!r})'


class Refused:
    __slots__ = ('reason', 'account')

    def __init__(self, reason, account):
        self.reason = reason
        self.account = account

    def __repr__(self):
        return f'Refused({self.reason!r}, {self.account!r})'


class RequestResult:
    """一端请求的办理结果。

    ``advanced_to`` 在请求携带的口令变更已成立时为新的账号代，否则为 ``None``。
    ``state`` 用于需要再次核验的事项：``pending-sync``、``relogin-required``
    或 ``completed``。
    """

    __slots__ = ('outcome', 'session', 'advanced_to', 'state')

    def __init__(self, outcome, session=None, advanced_to=None, state=None):
        self.outcome = outcome
        self.session = session
        self.advanced_to = advanced_to
        self.state = state

    def __repr__(self):
        return (f'RequestResult({self.outcome!r}, session={self.session!r}, '
                f'advanced_to={self.advanced_to!r}, state={self.state!r})')


class UpgradeTicket:
    """已验证旧口令、尚未完成的升级凭据。

    新校验记录在验证当时就按新参数算好，凭据里不保留口令。延迟完成时若账号
    已被另一端的口令变更推进，凭据只能作废，不能覆盖新记录。
    """

    __slots__ = ('account', 'terminal', 'verified_generation', 'profile', 'salt', 'verifier')

    def __init__(self, account, terminal, verified_generation, profile, salt, verifier):
        self.account = account
        self.terminal = terminal
        self.verified_generation = verified_generation
        self.profile = profile
        self.salt = salt
        self.verifier = verifier

    def __repr__(self):
        return (f'UpgradeTicket({self.account!r}, terminal={self.terminal!r}, '
                f'verified_generation={self.verified_generation!r}, '
                f'profile={self.profile!r})')


class UpgradeOutcome:
    __slots__ = ('status', 'from_generation', 'to_generation')

    def __init__(self, status, from_generation, to_generation):
        self.status = status
        self.from_generation = from_generation
        self.to_generation = to_generation

    def __repr__(self):
        return (f'UpgradeOutcome({self.status!r}, {self.from_generation!r}'
                f'->{self.to_generation!r})')


class Confirmation:
    __slots__ = ('state', 'generation')

    def __init__(self, state, generation=None):
        self.state = state
        self.generation = generation

    def __repr__(self):
        return f'Confirmation({self.state!r}, generation={self.generation!r})'


class AuditView:
    """审计可见内容，不含校验值、盐或口令。"""

    __slots__ = ('account', 'generation', 'profile', 'pending_terminals', 'entries')

    def __init__(self, account, generation, profile, pending_terminals, entries):
        self.account = account
        self.generation = generation
        self.profile = profile
        self.pending_terminals = pending_terminals
        self.entries = entries

    def __repr__(self):
        return (f'AuditView({self.account!r}, generation={self.generation!r}, '
                f'profile={self.profile!r}, pending_terminals={self.pending_terminals!r}, '
                f'entries={self.entries!r})')


class _Account:
    __slots__ = ('id', 'person', 'display', 'generation', 'profile', 'salt', 'verifier')

    def __init__(self, record):
        self.id = _text(record, 'id')
        self.person = _text(record, 'person')
        self.display = record.get('display')
        self.generation = _int(record, 'generation')
        self.profile = _text(record, 'profile')
        self.salt = _hex(record, 'salt_hex')
        self.verifier = _hex(record, 'verifier_hex')

    def adopted(self, profile, salt, verifier):
        self.generation += 1
        self.profile = profile
        self.salt = salt
        self.verifier = verifier


class _Terminal:
    __slots__ = ('id', 'profiles', 'generations', 'observed_at', 'outbox')

    def __init__(self, record):
        self.id = _text(record, 'id')
        self.profiles = frozenset(_text_list(record, 'profiles'))
        self.generations = _int_map(record, 'generations')
        self.observed_at = _int(record, 'observed_at')
        self.outbox = []

    def supports(self, profile):
        return profile in self.profiles

    def can_verify(self, account, generation):
        return self.generations.get(account) == generation

    def add_outbox(self, message):
        for index, existing in enumerate(self.outbox):
            if existing['account'] == message['account']:
                self.outbox[index] = message
                return
        self.outbox.append(message)


class _Session:
    __slots__ = ('id', 'account', 'terminal', 'level', 'until', 'authenticated_generation')

    def __init__(self, record):
        self.id = _text(record, 'id')
        self.account = _text(record, 'account')
        self.terminal = _text(record, 'terminal')
        if record.get('level') != 'ordinary':
            raise RecordError(f'sessions.json {self.id}: level 只支持 ordinary')
        self.level = record['level']
        self.until = _int(record, 'until', optional=True)
        self.authenticated_generation = _int(record, 'generation', optional=True)

    def valid_at(self, now):
        return self.until is None or now < self.until


class _Signature:
    """变更前已签认的事实，按不可变快照留存。"""

    __slots__ = ('id', 'account', 'terminal', 'generation', 'at', 'action')

    def __init__(self, record):
        self.id = _text(record, 'id')
        self.account = _text(record, 'account')
        self.terminal = _text(record, 'terminal')
        self.generation = _int(record, 'generation')
        self.at = _int(record, 'at')
        self.action = _text(record, 'action')

    def public(self):
        return {
            'id': self.id,
            'account': self.account,
            'terminal': self.terminal,
            'generation': self.generation,
            'action': self.action,
            'at': self.at,
        }


class _Event:
    __slots__ = ('account', 'terminal', 'kind', 'detail')

    def __init__(self, account, terminal, kind, detail):
        self.account = account
        self.terminal = terminal
        self.kind = kind
        self.detail = dict(detail)

    def public(self):
        result = {'account': self.account, 'terminal': self.terminal, 'event': self.kind}
        result.update(self.detail)
        return result


def _text(record, key):
    value = record.get(key) if isinstance(record, dict) else None
    if not isinstance(value, str) or not value:
        raise RecordError(f'缺少有效字段 {key}')
    return value


def _int(record, key, optional=False):
    value = record.get(key)
    if value is None and optional:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise RecordError(f'字段 {key} 应为非负整数')
    return value


def _hex(record, key):
    value = _text(record, key)
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise RecordError(f'字段 {key} 应为十六进制') from None


def _text_list(record, key):
    value = record.get(key)
    if not isinstance(value, list) or not value:
        raise RecordError(f'字段 {key} 应为非空数组')
    result = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise RecordError(f'字段 {key} 含无效项')
        result.append(item)
    return result


def _int_map(record, key):
    value = record.get(key)
    if not isinstance(value, dict):
        raise RecordError(f'字段 {key} 应为对象')
    result = {}
    for name, number in value.items():
        if not isinstance(name, str) or not name:
            raise RecordError(f'字段 {key} 含无效编号')
        if not isinstance(number, int) or isinstance(number, bool) or number < 0:
            raise RecordError(f'字段 {key} 含无效代')
        result[name] = number
    return result


def _load(path):
    records = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(records, list):
        raise RecordError(f'{path.name} 应为记录数组')
    seen = set()
    for record in records:
        name = record.get('id') if isinstance(record, dict) else None
        if not isinstance(name, str) or not name or name in seen:
            raise RecordError(f'{path.name} 含无效或重复编号')
        seen.add(name)
    return records


def _derive(password, salt, iterations):
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)


class Transition:
    def __init__(self, accounts, profiles, terminals, sessions, signatures):
        self._profiles = {}
        for record in profiles:
            name = _text(record, 'id')
            algorithm = _text(record, 'algorithm')
            if algorithm != 'PBKDF2-HMAC-SHA256':
                raise RecordError(f'不支持的校验算法 {algorithm}')
            self._profiles[name] = {'algorithm': algorithm,
                                    'iterations': _int(record, 'iterations')}
        if not self._profiles:
            raise RecordError('缺少校验参数')
        self._accounts = {}
        for record in accounts:
            account = _Account(record)
            if account.profile not in self._profiles:
                raise RecordError(f'{account.id}: 参数 {account.profile} 未登记')
            if account.id in self._accounts:
                raise RecordError(f'账号编号重复: {account.id}')
            self._accounts[account.id] = account
        self._terminals = {}
        for record in terminals:
            terminal = _Terminal(record)
            if terminal.id in self._terminals:
                raise RecordError(f'终端编号重复: {terminal.id}')
            for profile in terminal.profiles:
                if profile not in self._profiles:
                    raise RecordError(f'{terminal.id}: 参数 {profile} 未登记')
            self._terminals[terminal.id] = terminal
        self._sessions = {}
        for record in sessions:
            session = _Session(record)
            if session.account not in self._accounts:
                raise RecordError(f'{session.id}: 账号 {session.account} 未登记')
            if session.terminal not in self._terminals:
                raise RecordError(f'{session.id}: 终端 {session.terminal} 未登记')
            self._sessions[session.id] = session
        self._signatures = {}
        for record in signatures:
            fact = _Signature(record)
            if fact.account not in self._accounts:
                raise RecordError(f'{fact.id}: 账号 {fact.account} 未登记')
            if fact.terminal not in self._terminals:
                raise RecordError(f'{fact.id}: 终端 {fact.terminal} 未登记')
            self._signatures[fact.id] = fact
        self._history = []
        self._entries = {}
        self._sequence = 0

    @classmethod
    def from_directory(cls, directory=None):
        directory = Path(directory) if directory is not None else Path(__file__).parent / 'records'
        accounts = _load(directory / 'accounts.json')
        terminals = _load(directory / 'terminals.json')
        sessions = _load(directory / 'sessions.json')
        signature_file = directory / 'signatures.json'
        extra = _load(signature_file) if signature_file.exists() else []
        return cls(
            accounts=[record for record in accounts if 'person' in record],
            profiles=[record for record in accounts if 'algorithm' in record],
            terminals=terminals,
            sessions=[record for record in sessions if 'action' not in record],
            signatures=[record for record in sessions if 'action' in record] + extra,
        )

    # ---------------------------------------------------------------- 公开查询

    def account_person(self, account):
        """账号归属只按 ``person`` 字段。"""
        return self._accounts[account].person

    def person_accounts(self, person):
        return tuple(sorted(name for name, record in self._accounts.items()
                            if record.person == person))

    def account_generation(self, account):
        return self._accounts[account].generation

    def account_profile(self, account):
        return self._accounts[account].profile

    def terminal_profiles(self, terminal):
        return tuple(sorted(self._terminals[terminal].profiles))

    def terminals(self):
        return tuple(sorted(self._terminals))

    def known_profiles(self):
        return tuple(sorted(self._profiles))

    def session_generation(self, session_id):
        session = self._sessions.get(session_id)
        return session.authenticated_generation if session is not None else None

    # ---------------------------------------------------------------- 登录

    def authenticate(self, account, password, terminal, now):
        """按终端当前可用的参数校验口令。只更新内存中的观察记录。"""
        if terminal not in self._terminals:
            return Refused(UNKNOWN_TERMINAL, terminal)
        device = self._terminals[terminal]
        record = self._accounts.get(account)
        if record is None:
            return Refused(UNKNOWN_ACCOUNT, account)
        if not device.supports(record.profile):
            self._record(account, terminal, 'auth-refused',
                         {'reason': PROFILE_UNSUPPORTED, 'generation': record.generation,
                          'profile': record.profile, 'at': now})
            return Refused(PROFILE_UNSUPPORTED, account)
        if not device.can_verify(account, record.generation):
            self._record(account, terminal, 'auth-refused',
                         {'reason': STALE, 'generation': record.generation,
                          'profile': record.profile, 'at': now})
            return Refused(STALE, account)
        candidate = _derive(password, record.salt,
                            self._profiles[record.profile]['iterations'])
        if not hmac.compare_digest(candidate, record.verifier):
            self._record(account, terminal, 'auth-refused',
                         {'reason': MISMATCH, 'generation': record.generation,
                          'profile': record.profile, 'at': now})
            return Refused(MISMATCH, account)
        self._record(account, terminal, 'auth-ok',
                     {'generation': record.generation, 'profile': record.profile, 'at': now})
        return Authenticated(account, record.generation, record.profile)

    # ---------------------------------------------------------------- 口令变更 / 升级

    def _advance(self, account, verifier, salt, profile, from_verified, terminal, now):
        """旧口令已验证后，写入下一代校验记录。

        ``from_verified`` 是本次请求依据的旧代；若账号已被另一端的变更推进，
        本次不覆盖并返回 ``Refused(stale)``。
        """
        record = self._accounts[account]
        if record.generation != from_verified:
            self._record(account, terminal, 'change-superseded',
                         {'verified': from_verified, 'generation': record.generation})
            return Refused(STALE, account)
        record.adopted(profile, salt, verifier)
        self._record(account, terminal, 'credential-changed',
                     {'to_generation': record.generation, 'profile': profile, 'at': now})
        self._sync(account, terminal, record.generation, profile, now)
        return record.generation

    def change_password(self, account, old_password, new_password, terminal, now):
        """新口令变更立即取代旧校验记录。"""
        if terminal not in self._terminals:
            return RequestResult(UNKNOWN_TERMINAL)
        verified = self.authenticate(account, old_password, terminal, now)
        if isinstance(verified, Refused):
            return RequestResult(verified.reason)
        record = self._accounts[account]
        salt = secrets.token_bytes(16)
        verifier = _derive(new_password, salt, self._profiles[record.profile]['iterations'])
        generation = self._advance(account, verifier, salt, record.profile,
                                   verified.generation, terminal, now)
        if isinstance(generation, Refused):
            return RequestResult(generation.reason)
        return RequestResult(AUTHENTICATED, advanced_to=generation)

    def begin_upgrade(self, account, password, terminal, now):
        """只在已验证当前口令后发放升级凭据。"""
        if terminal not in self._terminals:
            return Refused(UNKNOWN_TERMINAL, terminal)
        verified = self.authenticate(account, password, terminal, now)
        if isinstance(verified, Refused):
            return verified
        device = self._terminals[terminal]
        record = self._accounts[account]
        current = self._profiles[record.profile]['iterations']
        targets = [name for name in device.profiles
                   if self._profiles[name]['iterations'] > current]
        if not targets:
            return UpgradeTicket(account, terminal, verified.generation,
                                 record.profile, None, None)
        target = max(targets, key=lambda name: self._profiles[name]['iterations'])
        salt = secrets.token_bytes(16)
        target_profile = self._profiles[target]
        verifier = _derive(password, salt, target_profile['iterations'])
        return UpgradeTicket(account, terminal, verified.generation, target, salt, verifier)

    def complete_upgrade(self, ticket, now):
        """完成升级；若期间已有新口令变更成立，凭据作废且不覆盖。"""
        record = self._accounts.get(ticket.account)
        if record is None:
            return UpgradeOutcome(UNKNOWN_ACCOUNT, None, None)
        if record.generation != ticket.verified_generation:
            self._record(ticket.account, ticket.terminal, 'change-superseded',
                         {'verified': ticket.verified_generation,
                          'generation': record.generation})
            return UpgradeOutcome(SUPERSEDED, ticket.verified_generation, record.generation)
        if self._terminals.get(ticket.terminal) is None:
            return UpgradeOutcome(UNKNOWN_TERMINAL, record.generation, record.generation)
        if ticket.salt is None or not self._terminals[ticket.terminal].supports(ticket.profile):
            self._record(ticket.account, ticket.terminal, 'upgrade-unavailable',
                         {'generation': record.generation, 'profile': record.profile})
            return UpgradeOutcome(NOT_ADOPTED, record.generation, record.generation)
        before = record.generation
        advanced = self._advance(ticket.account, ticket.verifier, ticket.salt,
                                 ticket.profile, before, ticket.terminal, now)
        if isinstance(advanced, Refused):
            return UpgradeOutcome(SUPERSEDED, before, self._accounts[ticket.account].generation)
        self._record(ticket.account, ticket.terminal, 'upgrade-adopted',
                     {'from_generation': before, 'to_generation': advanced,
                      'profile': ticket.profile})
        return UpgradeOutcome(ADOPTED, before, advanced)

    def upgrade(self, account, password, terminal, now):
        """验证并立即完成一次升级。"""
        ticket = self.begin_upgrade(account, password, terminal, now)
        if isinstance(ticket, Refused):
            return UpgradeOutcome(ticket.reason, None, None)
        return self.complete_upgrade(ticket, now)

    # ---------------------------------------------------------------- 分端同步

    def _sync(self, account, source, generation, profile, now):
        """把新的代与参数版本通知各端；源端自己的观察直接更新。

        这不会改变任何终端持有哪几套参数（那由配置发放决定），
        也不会把终端尚未签收的旧通知带过新代。
        """
        message = {'account': account, 'generation': generation,
                   'profile': profile, 'issued_at': now}
        for device in self._terminals.values():
            if device.id == source:
                device.generations[account] = generation
                continue
            device.add_outbox(dict(message))
            self._record(account, device.id, 'credential-message',
                         {'generation': generation, 'profile': profile})

    def deliver_profile(self, terminal, profile, now):
        """分点过后接到新的校验参数配置。"""
        if terminal not in self._terminals:
            raise KeyError(terminal)
        if profile not in self._profiles:
            raise KeyError(profile)
        device = self._terminals[terminal]
        if profile in device.profiles:
            return False
        device.profiles = frozenset(device.profiles | {profile})
        self._record(None, terminal, 'config-delivered',
                     {'profile': profile, 'at': now})
        return True

    def pending_receipts(self, terminal):
        """该终端尚未签收的通知；只涉及它自己。"""
        return tuple(dict(message) for message in self._terminals[terminal].outbox)

    def acknowledge(self, terminal, account, generation):
        """分点回执：只更新本终端对账号当前代的观察。

        未持有该代参数、代次不符或账号已再次变更时不能签收；签收只影响本端。
        """
        device = self._terminals.get(terminal)
        if device is None:
            return False
        for index, message in enumerate(device.outbox):
            if message['account'] != account:
                continue
            record = self._accounts[account]
            if message['generation'] != generation or record.generation != generation:
                device.outbox[index] = dict(message, state='superseded')
                return False
            if not device.supports(message['profile']):
                device.outbox[index] = dict(message, state='profile-missing')
                return False
            device.outbox.pop(index)
            device.generations[account] = generation
            self._record(account, terminal, 'credential-acknowledged',
                         {'generation': generation})
            return True
        return False

    def pending_migration_terminals(self, account):
        record = self._accounts[account]
        return tuple(sorted(
            device.id for device in self._terminals.values()
            if not device.can_verify(account, record.generation)
            or not device.supports(record.profile)
        ))

    # ---------------------------------------------------------------- 会话与事项

    def request(self, session_id, action, now, password=None):
        """在已发放的普通会话上办理事项。

        查看公开排班只需会话尚未过期；签认与登记补办须再次核验当前口令。
        本端尚未核对到当前记录时为 ``pending-sync``；会话所依据的口令已被
        新变更取代、需重新登录时为 ``relogin-required``。
        """
        session = self._sessions.get(session_id)
        if session is None:
            return RequestResult(DENIED)
        if not session.valid_at(now):
            return RequestResult(DENIED, session=session)
        if action == PUBLIC_ACTION:
            return RequestResult(ALLOWED, session=session)
        if action not in REVERIFY_ACTIONS:
            return RequestResult(DENIED, session=session)
        record = self._accounts[session.account]
        if not self._terminals[session.terminal].can_verify(
                session.account, record.generation):
            return RequestResult(PENDING_SYNC, session=session, state=PENDING_SYNC)
        if password is None:
            return RequestResult(RELOGIN_REQUIRED, session=session, state=RELOGIN_REQUIRED)
        verified = self.authenticate(session.account, password, session.terminal, now)
        if isinstance(verified, Refused):
            if verified.reason == STALE:
                return RequestResult(RELOGIN_REQUIRED, session=session,
                                     state=RELOGIN_REQUIRED)
            return RequestResult(verified.reason, session=session)
        return RequestResult(ALLOWED, session=session, state=COMPLETED)

    def sign(self, session_id, now, password, action='sign'):
        """再次核验当前口令后签认；新事实按当前代留存。"""
        return self._act(session_id, action, now, password)

    def register(self, session_id, now, password):
        """登记补办。"""
        return self._act(session_id, 'register', now, password)

    def _act(self, session_id, action, now, password):
        result = self.request(session_id, action, now, password=password)
        if result.outcome != ALLOWED:
            return result
        session = self._sessions[session_id]
        self._sequence += 1
        fact = _Signature({
            'id': f'{session_id}:{action}:{self._sequence}',
            'account': session.account,
            'terminal': session.terminal,
            'generation': self._accounts[session.account].generation,
            'at': now,
            'action': action,
        })
        self._signatures[fact.id] = fact
        self._record(session.account, session.terminal, 'signed',
                     {'action': action, 'generation': fact.generation, 'at': now})
        return result

    def signed_facts(self):
        """全部签认事实，包括变更前的；旧事实不被改写。"""
        return tuple(fact.public() for fact in self._signatures.values())

    def pending_confirmations(self):
        """变更前已签认、尚需主管处理同步确认或登记补办的事项。

        未登记的旧事实按 ``pending-sync`` 列出；已由 ``confirm`` 办理的旧事实
        不再出现，但事实本身仍保留在 ``signed_facts`` 中。
        """
        result = []
        for fact in self._signatures.values():
            record = self._accounts[fact.account]
            if fact.generation == record.generation:
                continue
            entry = self._entries.get(fact.id)
            state = entry['state'] if entry is not None else PENDING_SYNC
            if state == COMPLETED:
                continue
            result.append({
                'signature': fact.public(),
                'state': state,
                'current_generation': record.generation,
                'current_profile': record.profile,
            })
        return result

    def confirm(self, signature_id, terminal, now):
        """主管确认同步或登记补办；只登记本事实的办理状态。"""
        fact = self._signatures.get(signature_id)
        if fact is None:
            raise KeyError(signature_id)
        record = self._accounts[fact.account]
        if fact.generation == record.generation:
            self._entries[signature_id] = {'state': COMPLETED}
            return Confirmation(COMPLETED, record.generation)
        entry = self._entries.setdefault(signature_id, {'state': PENDING_SYNC})
        if entry['state'] == COMPLETED:
            return Confirmation(COMPLETED, record.generation)
        device = self._terminals.get(terminal)
        if device is None or not device.can_verify(fact.account, record.generation) \
                or not device.supports(record.profile):
            return Confirmation(PENDING_SYNC, record.generation)
        entry['state'] = COMPLETED
        self._record(fact.account, terminal, 'confirmation-completed',
                     {'signature': signature_id, 'generation': record.generation,
                      'at': now})
        return Confirmation(COMPLETED, record.generation)

    # ---------------------------------------------------------------- 审计

    def audit_view(self, account):
        """审计只需要：哪一端仍待迁移、参数版本、可继续办理的入口。"""
        record = self._accounts[account]
        pending = self.pending_migration_terminals(account)
        current = tuple(sorted(
            device.id for device in self._terminals.values()
            if device.can_verify(account, record.generation)
            and device.supports(record.profile)
        ))
        return AuditView(
            account=account,
            generation=record.generation,
            profile=record.profile,
            pending_terminals=pending,
            entries={'continue': current, 'awaiting-sync': pending},
        )

    def events(self):
        """不含校验值、盐或口令的变更记录。"""
        return tuple(event.public() for event in self._history)

    # ---------------------------------------------------------------- 内部

    def _record(self, account, terminal, kind, detail):
        self._history.append(_Event(account, terminal, kind, detail))
