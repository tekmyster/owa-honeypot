import os
import json
import logging
import sys
import socket
import hashlib
import hmac
import ipaddress
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import wraps
from flask import Flask, redirect, render_template, request, send_from_directory, Response, make_response, g
from pythonjsonlogger import jsonlogger

try:
    import requests
except ImportError:
    requests = None

# Configuration: Remote ELK shipping
REMOTE_ELK_ENABLE = os.getenv('REMOTE_ELK_ENABLE', 'false').lower() == 'true'
ELK_URL = os.getenv('ELK_URL', 'https://elk.example.com:9200')
ELK_INDEX = os.getenv('ELK_INDEX', 'tpot-logs-%{+YYYY.MM.dd}')
ELK_USER = os.getenv('ELK_USER', None)
ELK_PASS = os.getenv('ELK_PASS', None)
ELK_USE_SSL = os.getenv('ELK_USE_SSL', 'true').lower() == 'true'
TPOT_LOG_PATH = os.getenv('TPOT_LOG_PATH', '/var/log/owa-honeypot/owa-honeypot.jsonl')

# OWAPOT_SESSION_CORRELATION_V1
TRUSTED_PROXY_NETWORKS = tuple(
    ipaddress.ip_network(value.strip(), strict=False)
    for value in os.getenv(
        'TRUSTED_PROXY_NETWORKS',
        '127.0.0.0/8',
    ).split(',')
    if value.strip()
)
SESSION_COOKIE_NAME = os.getenv('SESSION_COOKIE_NAME', 'ASP.NET_SessionId')
SESSION_IDLE_SECONDS = int(os.getenv('SESSION_IDLE_SECONDS', '1800'))
SESSION_ABSOLUTE_SECONDS = int(os.getenv('SESSION_ABSOLUTE_SECONDS', '86400'))
MAX_BODY_BYTES = int(os.getenv('MAX_BODY_BYTES', '1048576'))
EXCHANGE_BUILD = os.getenv('EXCHANGE_BUILD', '15.1.1466.3')
IIS_SERVER = os.getenv('IIS_SERVER', 'Microsoft-IIS/8.5')
EXCHANGE_FRONTEND_SERVER = os.getenv('EXCHANGE_FRONTEND_SERVER', 'MAIL01')
EXCHANGE_BACKEND_SERVER = os.getenv('EXCHANGE_BACKEND_SERVER', 'MAIL01')
EXCHANGE_AUTH_REALM = os.getenv('EXCHANGE_AUTH_REALM', 'owa')
SESSION_STATE_PATH = os.getenv(
    'SESSION_STATE_PATH',
    os.path.join(os.path.dirname(TPOT_LOG_PATH), 'owapot-state.sqlite3'),
)
CORRELATION_KEY_PATH = os.getenv(
    'CORRELATION_KEY_PATH',
    os.path.join(os.path.dirname(TPOT_LOG_PATH), '.owapot-correlation-key'),
)


def load_or_create_correlation_key():
    os.makedirs(os.path.dirname(CORRELATION_KEY_PATH), exist_ok=True)
    try:
        with open(CORRELATION_KEY_PATH, 'rb') as handle:
            key = handle.read()
        if len(key) >= 32:
            return key
    except FileNotFoundError:
        pass

    key = secrets.token_bytes(32)
    try:
        fd = os.open(CORRELATION_KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(key)
        return key
    except FileExistsError:
        with open(CORRELATION_KEY_PATH, 'rb') as handle:
            return handle.read()


CORRELATION_KEY = load_or_create_correlation_key()


def valid_ip(value):
    try:
        return ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None


def trusted_proxy(value):
    address = valid_ip(value)
    return bool(address and any(address in network for network in TRUSTED_PROXY_NETWORKS))


def source_is_global(value):
    address = valid_ip(value)
    return bool(address and address.is_global)


def normalize_uri(path):
    value = re.sub(r'/+', '/', (path or '/').split('?', 1)[0].lower())
    value = re.sub(r'[0-9a-f]{24,}', '{token}', value)
    value = re.sub(r'(?<![a-z])\d{3,}(?![a-z])', '{number}', value)
    return value[:1024]


def classify_uri(path, method):
    value = normalize_uri(path)
    if value.startswith('/owa/auth/15.1.1466/themes/') or re.search(
        r'\.(?:css|js|gif|png|jpe?g|ico|svg|woff2?|ttf|eot)$', value
    ):
        return value, 'static_asset', False, 'asset'
    if value in ('/', '/owa', '/owa/', '/exchange', '/exchange/', '/webmail', '/webmail/'):
        return value, 'landing', False, 'landing'
    if value == '/owa/auth.owa':
        if method == 'POST':
            return value, 'owa_login', True, 'credential_submission'
        return value, 'owa_login', False, 'landing'
    if value.startswith('/edl/'):
        return value, 'edl_service', False, 'service_probe'

    first = value.strip('/').split('/', 1)[0] or 'root'
    known = {
        'ecp': 'ecp',
        'ews': 'ews',
        'microsoft-server-activesync': 'activesync',
        'powershell': 'powershell',
        'rpc': 'rpc',
    }
    return value, known.get(first, 'other_web'), True, 'endpoint_probe'


def actor_identifier(client_ip, user_agent, host):
    material = '|'.join((client_ip or '', (user_agent or '')[:512], (host or '').lower()))
    digest = hmac.new(CORRELATION_KEY, material.encode('utf-8', 'replace'), hashlib.sha256)
    return digest.hexdigest()[:32]


class ObservationState:
    def __init__(self, path):
        self.path = path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self._setup()

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.path, timeout=5)
        connection.execute('PRAGMA busy_timeout=5000')
        connection.execute('PRAGMA foreign_keys=ON')
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _setup(self):
        with self.connect() as connection:
            connection.execute('PRAGMA journal_mode=WAL')
            connection.executescript(
                'CREATE TABLE IF NOT EXISTS observations ('
                'kind TEXT NOT NULL, identifier TEXT NOT NULL, first_seen INTEGER NOT NULL, '
                'last_seen INTEGER NOT NULL, request_count INTEGER NOT NULL DEFAULT 0, '
                'credential_attempts INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (kind, identifier));'
                'CREATE TABLE IF NOT EXISTS observation_uris ('
                'kind TEXT NOT NULL, identifier TEXT NOT NULL, normalized_uri TEXT NOT NULL, '
                'first_seen INTEGER NOT NULL, PRIMARY KEY (kind, identifier, normalized_uri), '
                'FOREIGN KEY (kind, identifier) REFERENCES observations(kind, identifier) ON DELETE CASCADE);'
            )

    def session_is_valid(self, session_id, now):
        if not re.fullmatch(r'[0-9a-f]{32}', session_id or ''):
            return False
        with self.connect() as connection:
            row = connection.execute(
                'SELECT first_seen, last_seen FROM observations '
                'WHERE kind = ? AND identifier = ?',
                ('session', session_id),
            ).fetchone()
        return bool(
            row
            and row[0] >= now - SESSION_ABSOLUTE_SECONDS
            and row[1] >= now - SESSION_IDLE_SECONDS
        )

    def observe(self, session_id, actor_id, normalized_uri, active_uri, now):
        with self.connect() as connection:
            for kind, identifier in (('session', session_id), ('actor', actor_id)):
                connection.execute(
                    'INSERT INTO observations '
                    '(kind, identifier, first_seen, last_seen, request_count) '
                    'VALUES (?, ?, ?, ?, 1) '
                    'ON CONFLICT(kind, identifier) DO UPDATE SET '
                    'last_seen = excluded.last_seen, request_count = request_count + 1',
                    (kind, identifier, now, now),
                )
                if active_uri:
                    current = connection.execute(
                        'SELECT COUNT(*) FROM observation_uris WHERE kind = ? AND identifier = ?',
                        (kind, identifier),
                    ).fetchone()[0]
                    if current < 256:
                        connection.execute(
                            'INSERT OR IGNORE INTO observation_uris '
                            '(kind, identifier, normalized_uri, first_seen) VALUES (?, ?, ?, ?)',
                            (kind, identifier, normalized_uri, now),
                        )
            stats = self._stats(connection, session_id, actor_id)
            if secrets.randbelow(128) == 0:
                cutoff = now - SESSION_ABSOLUTE_SECONDS
                connection.execute('DELETE FROM observations WHERE last_seen < ?', (cutoff,))
        return stats

    def credential_attempt(self, session_id, actor_id):
        with self.connect() as connection:
            for kind, identifier in (('session', session_id), ('actor', actor_id)):
                connection.execute(
                    'UPDATE observations SET credential_attempts = credential_attempts + 1 '
                    'WHERE kind = ? AND identifier = ?',
                    (kind, identifier),
                )
            return self._stats(connection, session_id, actor_id)

    def _stats(self, connection, session_id, actor_id):
        result = {}
        for kind, identifier in (('session', session_id), ('actor', actor_id)):
            row = connection.execute(
                'SELECT first_seen, request_count, credential_attempts FROM observations '
                'WHERE kind = ? AND identifier = ?',
                (kind, identifier),
            ).fetchone()
            uri_count = connection.execute(
                'SELECT COUNT(*) FROM observation_uris WHERE kind = ? AND identifier = ?',
                (kind, identifier),
            ).fetchone()[0]
            result[kind] = {
                'first_seen': row[0],
                'request_count': row[1],
                'credential_attempts': row[2],
                'active_uri_count': uri_count,
            }
        return result

class ElasticsearchHandler(logging.Handler):
    """
    Logging handler to ship JSON payloads directly to Elasticsearch.
    """
    def __init__(self, elk_url, index, user=None, password=None, use_ssl=True):
        super().__init__()
        self.elk_url = elk_url.rstrip('/')
        self.index = index
        self.auth = (user, password) if user and password else None
        self.verify = use_ssl

    def emit(self, record):
        if requests is None:
            return
        payload = record.__dict__.get('extra', {}) or {}
        payload.setdefault('@timestamp', datetime.now(timezone.utc).isoformat())
        url = f"{self.elk_url}/{self.index}/_doc/"
        headers = {'Content-Type': 'application/json'}
        try:
            resp = requests.post(
                url,
                json=payload,
                headers=headers,
                auth=self.auth,
                verify=self.verify
            )
            resp.raise_for_status()
        except Exception:
            self.handleError(record)

# Setup logger

def setup_logger():
    logger = logging.getLogger('honeypot')
    logger.setLevel(logging.INFO)
    fmt = '%(asctime)s %(name)s %(levelname)s %(message)s'
    json_fmt = jsonlogger.JsonFormatter(fmt)

    # stdout handler (Filebeat/T-Pot)
    sh = logging.StreamHandler(sys.stdout)
    sh.setLevel(logging.INFO)
    sh.setFormatter(json_fmt)
    logger.addHandler(sh)

    # local file handler
    # Clear existing log file on startup
    try:
        open('dumpass.log', 'w').close()
    except Exception:
        pass
    fh = logging.FileHandler('dumpass.log')
    fh.setLevel(logging.INFO)
    fh.setFormatter(json_fmt)
    logger.addHandler(fh)

    # optional remote ELK handler
    if REMOTE_ELK_ENABLE and requests is not None:
        es = ElasticsearchHandler(ELK_URL, ELK_INDEX, ELK_USER, ELK_PASS, ELK_USE_SSL)
        es.setLevel(logging.INFO)
        logger.addHandler(es)

    return logger

logger = setup_logger()

def forwarded_client_ip():
    # Trust forwarding headers only when the socket peer is approved.
    peer = request.remote_addr or ''
    if not trusted_proxy(peer):
        return peer

    forwarded = request.headers.get('X-Forwarded-For', '')
    chain = [str(ip) for ip in (valid_ip(v) for v in forwarded.split(',')) if ip]
    chain.append(peer)
    for value in reversed(chain):
        if not trusted_proxy(value):
            return value

    real_ip = valid_ip(request.headers.get('X-Real-IP', ''))
    return str(real_ip) if real_ip else peer

def write_tpot_event(data):
    try:
        os.makedirs(os.path.dirname(TPOT_LOG_PATH), exist_ok=True)
        with open(TPOT_LOG_PATH, 'a', encoding='utf-8') as handle:
            handle.write(json.dumps(data, separators=(',', ':'), sort_keys=True) + '\n')
    except Exception:
        logger.exception('tpot_log_write_failed')

def layout_class_for_request():
    ua = (request.headers.get('User-Agent') or '').lower()
    if any(token in ua for token in ('iphone', 'android', 'mobile', 'windows phone', 'blackberry')):
        return 'mouse'
    if any(token in ua for token in ('ipad', 'tablet')):
        return 'twide'
    return 'mouse'

def detect_exploit(req):
    """Placeholder for future exploit signature detection."""
    return None

# Build Flask app
def create_app():
    app = Flask(__name__, instance_relative_config=True)
    # Preserve the requested Exchange virtual-directory spelling instead of
    # leaking Werkzeug's preferred rule through automatic 308 redirects.
    app.url_map.redirect_defaults = False
    app.config.from_mapping(
        SECRET_KEY=os.getenv('SECRET_KEY', 'dev'),
        MAX_CONTENT_LENGTH=MAX_BODY_BYTES,
    )
    os.makedirs(app.instance_path, exist_ok=True)
    observation_state = ObservationState(SESSION_STATE_PATH)

    @app.before_request
    def begin_observation():
        now = int(time.time())
        g.raw_body = ''
        supplied_session = request.cookies.get(SESSION_COOKIE_NAME, '')
        valid_session = observation_state.session_is_valid(supplied_session, now)
        g.session_id = supplied_session if valid_session else secrets.token_hex(16)
        g.session_new = not valid_session
        g.session_cookie_present = bool(supplied_session)
        g.request_id = secrets.token_hex(16)
        g.client_ip = forwarded_client_ip()
        g.actor_id = actor_identifier(
            g.client_ip,
            request.headers.get('User-Agent', ''),
            request.headers.get('Host', ''),
        )
        g.normalized_uri, g.uri_family, g.active_uri, g.interaction_class = classify_uri(
            request.path, request.method
        )
        g.observation_stats = observation_state.observe(
            g.session_id, g.actor_id, g.normalized_uri, g.active_uri, now
        )
        # Cache the bounded body before request.form consumes the stream so the
        # evidence event retains the original bytes.
        g.raw_body = request.get_data(cache=True, as_text=True)

    @app.after_request
    def persist_observation_cookie(response):
        response.set_cookie(
            SESSION_COOKIE_NAME,
            g.session_id,
            max_age=SESSION_IDLE_SECONDS,
            secure=True,
            httponly=True,
            samesite='Lax',
            path='/',
        )
        return response

    def record_credential_attempt():
        g.observation_stats = observation_state.credential_attempt(g.session_id, g.actor_id)

    def confidence_fields(credential_submitted):
        session = g.observation_stats['session']
        actor = g.observation_stats['actor']
        active_count = max(session['active_uri_count'], actor['active_uri_count'])
        attempt_count = max(session['credential_attempts'], actor['credential_attempts'])
        reasons = []
        score = 0
        edl_candidate = False

        if g.interaction_class == 'landing':
            score = 25
            reasons.append('owa_landing')
        elif g.interaction_class == 'endpoint_probe':
            score = 60
            reasons.append('active_endpoint_probe')
        elif g.interaction_class == 'asset':
            reasons.append('browser_asset')
        elif g.interaction_class == 'service_probe':
            reasons.append('service_path')

        if active_count >= 2:
            score = max(score, 90)
            reasons.append('multiple_active_uris')
        if active_count >= 3:
            score = 100
            edl_candidate = True
            reasons.append('three_or_more_active_uris')
        if credential_submitted:
            score = 100
            reasons.append('credentials_submitted')
        if attempt_count >= 3:
            score = 100
            edl_candidate = True
            reasons.append('three_or_more_credential_attempts')

        return score, edl_candidate, sorted(set(reasons))

    def log_event(**fields):
        timestamp = datetime.now(timezone.utc).isoformat()
        credential_submitted = bool(fields.get('credential_submitted'))
        confidence_score, edl_candidate, score_reasons = confidence_fields(credential_submitted)
        session_stats = g.observation_stats['session']
        actor_stats = g.observation_stats['actor']
        data = {
            '@timestamp': timestamp,
            'timestamp': timestamp,
            'type': 'OWA-Honeypot',
            'honeypot': 'owa-honeypot',
            'event_type': fields.get('event_type') or 'owa_request',
            'src_ip': g.client_ip,
            'client_ip': g.client_ip,
            'src_port': request.environ.get('REMOTE_PORT'),
            'peer': {'ip': g.client_ip, 'port': request.environ.get('REMOTE_PORT')},
            'proxy_peer_ip': request.remote_addr,
            'client_ip_source': 'trusted_forwarded' if trusted_proxy(request.remote_addr) else 'socket_peer',
            'source_is_global': source_is_global(g.client_ip),
            'request_id': g.request_id,
            'session_id': g.session_id,
            'session_new': g.session_new,
            'session_cookie_present': g.session_cookie_present,
            'actor_id': g.actor_id,
            'correlation_basis': 'cookie_and_actor' if not g.session_new else 'new_cookie_and_actor',
            'session_request_count': session_stats['request_count'],
            'actor_request_count': actor_stats['request_count'],
            'session_credential_attempts': session_stats['credential_attempts'],
            'actor_credential_attempts': actor_stats['credential_attempts'],
            'session_active_uri_count': session_stats['active_uri_count'],
            'actor_active_uri_count': actor_stats['active_uri_count'],
            'host': request.headers.get('Host', ''),
            'method': request.method,
            'path': request.path,
            'uri_path': request.path,
            'normalized_uri': g.normalized_uri,
            'uri_family': g.uri_family,
            'active_uri': g.active_uri,
            'interaction_class': g.interaction_class,
            'query_string': request.query_string.decode('utf-8'),
            'status_code': fields.get('status_code'),
            'user_agent': request.headers.get('User-Agent'),
            'referer': request.headers.get('Referer', ''),
            'x_forwarded_for': request.headers.get('X-Forwarded-For', ''),
            'auth_type': fields.get('auth_type'),
            'authorization_scheme': fields.get('authorization_scheme', ''),
            'auth_material_present': bool(fields.get('auth_material_present')),
            'challenge_schemes': fields.get('challenge_schemes', []),
            'endpoint_behavior': fields.get('endpoint_behavior', ''),
            'exchange_build': EXCHANGE_BUILD,
            'exchange_frontend_server': EXCHANGE_FRONTEND_SERVER,
            'exchange_backend_server': EXCHANGE_BACKEND_SERVER,
            'credential_submitted': credential_submitted,
            'malicious_confidence': confidence_score,
            'edl_candidate': edl_candidate,
            'score_reasons': score_reasons,
            'username': fields.get('username', ''),
            'password': fields.get('password', ''),
            'password_text': fields.get('password_text', ''),
            'raw_body': g.raw_body,
            'attempted_endpoints': fields.get('attempted_endpoints', []),
            'exploit_signature': detect_exploit(request),
            'cve_id': fields.get('cve_id'),
        }
        logger.info('owa_event', extra={'extra': data})
        write_tpot_event(data)

    def add_headers(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            resp = make_response(f(*args, **kwargs))
            request_id = g.request_id
            request_guid = (
                f'{request_id[:8]}-{request_id[8:12]}-{request_id[12:16]}-'
                f'{request_id[16:20]}-{request_id[20:]}'
            )
            headers = {
                'Server': IIS_SERVER,
                'X-Powered-By': 'ASP.NET',
                'X-AspNet-Version': '4.0.30319',
                'X-OWA-Version': EXCHANGE_BUILD,
                'X-FEServer': EXCHANGE_FRONTEND_SERVER,
                'X-BEServer': EXCHANGE_BACKEND_SERVER,
                'request-id': request_guid,
                'Cache-Control': 'no-cache, no-store',
                'Pragma': 'no-cache',
                'Expires': '-1',
            }
            for k, v in headers.items():
                resp.headers[k] = v
            return resp
        return wrapped

    def authorization_fields():
        raw_authorization = request.headers.get('Authorization', '').strip()
        scheme = raw_authorization.split(None, 1)[0] if raw_authorization else ''
        username = ''
        password = ''
        auth = request.authorization
        if auth and (auth.type or '').lower() == 'basic':
            username = auth.username or ''
            password = auth.password or ''
        return {
            'authorization_scheme': scheme,
            'auth_material_present': bool(raw_authorization),
            'credential_submitted': bool(raw_authorization),
            'username': username,
            'password': password,
        }

    def log_endpoint(status_code, behavior, challenges=()):
        fields = authorization_fields()
        if fields['auth_material_present']:
            record_credential_attempt()
        log_event(
            event_type='exchange_endpoint',
            auth_type=(fields['authorization_scheme'] or 'none').lower(),
            attempted_endpoints=[request.path],
            status_code=status_code,
            endpoint_behavior=behavior,
            challenge_schemes=list(challenges),
            **fields,
        )

    def challenge_response(challenges):
        log_endpoint(401, 'authentication_challenge', challenges)
        response = Response('', status=401)
        for challenge in challenges:
            response.headers.add('WWW-Authenticate', challenge)
        return response

    def redirect_endpoint(location, behavior):
        log_endpoint(302, behavior)
        return redirect(location, 302)

    # Error handlers
    @app.errorhandler(413)
    @add_headers
    def request_too_large(e):
        log_event(status_code=413)
        return Response('Request entity too large', status=413)

    @app.errorhandler(404)
    @add_headers
    def not_found(e):
        log_event(status_code=404)
        return render_template('404.html'), 404

    @app.errorhandler(405)
    @add_headers
    def method_not_allowed(e):
        log_event(status_code=405, endpoint_behavior='method_not_allowed')
        return Response('Method Not Allowed', status=405)

    @app.errorhandler(403)
    @add_headers
    def forbidden(e):
        log_event(status_code=403)
        return render_template('403.html'), 403

    @app.errorhandler(401)
    @add_headers
    def unauthorized(e):
        log_event(status_code=401)
        return render_template('401.html'), 401

    # OWA login flow with explicit blank user/pass handling
    @app.route('/owa/auth.owa', methods=['GET', 'POST'])
    @add_headers
    def auth():
        if request.method == 'GET':
            log_event(status_code=200)
            # Initial GET should not display an error
            return render_template('outlook_web.html', error=None, username='', layout_class=layout_class_for_request()), 200

        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        credential_submitted = bool(username or password)
        if credential_submitted:
            record_credential_attempt()
        log_event(
            event_type='owa_login',
            auth_type='form',
            username=username,
            password=password,
            status_code=200,
            auth_material_present=credential_submitted,
            credential_submitted=credential_submitted,
        )

        if not username:
            error = "You didn't enter a user name. Please try again."
        elif not password:
            error = "You didn't enter a password. Please try again."
        else:
            error = "The user name or password you entered isn't correct. Try entering it again."

        return render_template('outlook_web.html', error=error, username=username, layout_class=layout_class_for_request()), 200

    # Alias logon.aspx
    @app.route('/owa/auth/logon.aspx')
    @add_headers
    def owa_logon():
        return redirect_endpoint('/owa/auth.owa', 'owa_logon_redirect')

    @app.route('/owa')
    @app.route('/owa/')
    @add_headers
    def owa_root():
        return redirect_endpoint('/owa/auth.owa', 'owa_root_redirect')

    # Static assets
    @app.route('/owa/auth/15.1.1466/themes/resources/segoeui-regular.ttf')
    @add_headers
    def font_regular():
        return send_from_directory(app.static_folder, 'segoeui-regular.ttf', conditional=True)

    @app.route('/owa/auth/15.1.1466/themes/resources/segoeui-semilight.ttf')
    @add_headers
    def font_semilight():
        return send_from_directory(app.static_folder, 'segoeui-semilight.ttf', conditional=True)

    @app.route('/owa/auth/15.1.1466/themes/resources/favicon.ico')
    @add_headers
    def favicon():
        return send_from_directory(app.static_folder, 'favicon.ico', conditional=True)

    basic_challenge = f'Basic realm="{EXCHANGE_AUTH_REALM}"'

    # Exchange Control Panel uses the same forms-authentication surface as OWA.
    @app.route('/ecp', defaults={'subpath': ''}, methods=['GET', 'POST', 'HEAD'])
    @app.route('/ecp/', defaults={'subpath': ''}, methods=['GET', 'POST', 'HEAD'])
    @app.route('/ecp/<path:subpath>', methods=['GET', 'POST', 'HEAD'])
    @add_headers
    def ecp(subpath):
        return redirect_endpoint('/owa/auth.owa?url=/ecp/&reason=0', 'ecp_forms_redirect')

    # EWS exposes Basic and Windows-integrated authentication on the selected
    # legacy Exchange persona.
    @app.route('/EWS', defaults={'subpath': ''}, methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/EWS/', defaults={'subpath': ''}, methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/EWS/<path:subpath>', methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/ews', defaults={'subpath': ''}, methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/ews/', defaults={'subpath': ''}, methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/ews/<path:subpath>', methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @add_headers
    def ews(subpath):
        return challenge_response(('Negotiate', 'NTLM', basic_challenge))

    # Exchange ActiveSync advertises its supported protocol surface to OPTIONS
    # requests and challenges all other unauthenticated traffic.
    @app.route('/Microsoft-Server-ActiveSync', methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/Microsoft-Server-ActiveSync/', methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/microsoft-server-activesync', methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/microsoft-server-activesync/', methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @add_headers
    def active_sync():
        if request.method == 'OPTIONS':
            log_endpoint(200, 'activesync_options')
            response = Response('', status=200)
            response.headers['MS-ASProtocolVersions'] = '2.5,12.0,12.1,14.0,14.1,16.0,16.1'
            response.headers['MS-ASProtocolCommands'] = (
                'Sync,SendMail,SmartForward,SmartReply,GetAttachment,'
                'FolderSync,FolderCreate,FolderDelete,FolderUpdate,MoveItems,'
                'GetItemEstimate,MeetingResponse,Search,Settings,Ping,'
                'ItemOperations,Provision,ResolveRecipients,ValidateCert'
            )
            response.headers['Allow'] = 'OPTIONS, POST'
            return response
        return challenge_response((basic_challenge,))

    # Remote PowerShell commonly exposes Basic and Windows-integrated
    # authentication on older on-premises deployments.
    @app.route('/PowerShell', defaults={'subpath': ''}, methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/PowerShell/', defaults={'subpath': ''}, methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/PowerShell/<path:subpath>', methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/powershell', defaults={'subpath': ''}, methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/powershell/', defaults={'subpath': ''}, methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/powershell/<path:subpath>', methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @add_headers
    def powershell(subpath):
        return challenge_response((basic_challenge, 'Negotiate', 'NTLM'))

    # Outlook Anywhere / RPC presents Windows-integrated authentication.
    @app.route('/Rpc', defaults={'subpath': ''}, methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/Rpc/', defaults={'subpath': ''}, methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/Rpc/<path:subpath>', methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/rpc', defaults={'subpath': ''}, methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/rpc/', defaults={'subpath': ''}, methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/rpc/<path:subpath>', methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/RpcWithCert', defaults={'subpath': ''}, methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/RpcWithCert/', defaults={'subpath': ''}, methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @app.route('/RpcWithCert/<path:subpath>', methods=['GET', 'POST', 'OPTIONS', 'HEAD'])
    @add_headers
    def rpc(subpath):
        return challenge_response(('Negotiate', 'NTLM'))

    # Autodiscover is intentionally not registered here. It is owned by the
    # production mail platform and must remain separately routed.

    # Generic legacy Exchange/IIS endpoints still produce a complete event
    # before returning an authentication challenge.
    stub_paths = [
        '/Abs/', '/aspnet_client/', '/AutoUpdate/', '/CertEnroll/',
        '/CertSrv/', '/Conf/', '/DeviceUpdateFiles_Ext/', '/DeviceUpdateFiles_Int/',
        '/Etc/', '/Exchweb/', '/GroupExpansion/', '/OAB/', '/ocsp/',
        '/PhoneConferencing/', '/Public/', '/RequestHandler/',
        '/RequestHandlerExt/', '/Rgs/', '/UnifiedMessaging/'
    ]
    for idx, path in enumerate(stub_paths):
        endpoint = f'stub_{idx}'
        def mkview(p):
            @add_headers
            def view():
                return challenge_response((basic_challenge,))
            return view
        app.add_url_rule(path, endpoint, mkview(path))

    # Root & alias routes
    @app.route('/')
    @app.route('/exchange/')
    @app.route('/webmail/')
    @app.route('/exchange')
    @app.route('/webmail')
    @add_headers
    def index():
        # Render the login page on the originally requested root/alias. Some
        # HTTPS-first mobile clients discard the relative 302 before following
        # it, which makes an otherwise successful honeypot route look closed.
        log_event(status_code=200)
        return render_template('outlook_web.html', error=None, username='', layout_class=layout_class_for_request()), 200

    return app

if __name__ == '__main__':
    create_app().run(host='0.0.0.0', port=int(os.getenv('PORT', '8088')))
