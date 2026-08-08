import json
import os
import tempfile
import unittest
from pathlib import Path


TEST_STATE = tempfile.TemporaryDirectory()
TEST_ROOT = Path(TEST_STATE.name)
os.environ['TPOT_LOG_PATH'] = str(TEST_ROOT / 'events.jsonl')
os.environ['SESSION_STATE_PATH'] = str(TEST_ROOT / 'state.sqlite3')
os.environ['CORRELATION_KEY_PATH'] = str(TEST_ROOT / 'correlation.key')
os.environ['TRUSTED_PROXY_NETWORKS'] = '127.0.0.0/8'

import owa_pot  # noqa: E402


class SessionCorrelationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = owa_pot.create_app()
        cls.app.config.update(TESTING=True)

    def events(self):
        path = Path(os.environ['TPOT_LOG_PATH'])
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()]

    def request_options(self, source='198.51.100.42'):
        return {
            'base_url': 'https://mail.example.test',
            'environ_base': {'REMOTE_ADDR': '127.0.0.1'},
            'headers': {
                'Host': 'mail.example.test',
                'User-Agent': 'owapot-test-agent',
                'X-Forwarded-For': source,
            },
        }

    def test_secure_server_validated_session_and_credential_counter(self):
        client = self.app.test_client()
        options = self.request_options('198.51.100.51')

        response = client.get('/', **options)
        cookie = response.headers['Set-Cookie']
        self.assertRegex(cookie, r'ASP.NET_SessionId=[0-9a-f]{32}')
        self.assertIn('Secure', cookie)
        self.assertIn('HttpOnly', cookie)
        self.assertIn('SameSite=Lax', cookie)

        for attempt in range(1, 4):
            response = client.post(
                '/owa/auth.owa',
                data={'username': 'test-user', 'password': 'test-secret'},
                **options,
            )
            self.assertEqual(response.status_code, 200)
            event = self.events()[-1]
            self.assertEqual(event['session_credential_attempts'], attempt)
            self.assertEqual(event['username'], 'test-user')
            self.assertEqual(event['password'], 'test-secret')
            self.assertIn('password=test-secret', event['raw_body'])

        related = [event for event in self.events() if event['src_ip'] == '198.51.100.51']
        self.assertEqual(len({event['session_id'] for event in related}), 1)
        self.assertEqual(len({event['request_id'] for event in related}), 4)
        self.assertTrue(related[-1]['edl_candidate'])
        self.assertIn('three_or_more_credential_attempts', related[-1]['score_reasons'])

    def test_untrusted_peer_cannot_spoof_forwarded_address(self):
        client = self.app.test_client()
        response = client.get(
            '/',
            base_url='https://mail.example.test',
            environ_base={'REMOTE_ADDR': '203.0.113.77'},
            headers={'X-Forwarded-For': '8.8.8.8', 'User-Agent': 'spoof-test'},
        )
        self.assertEqual(response.status_code, 200)
        event = self.events()[-1]
        self.assertEqual(event['src_ip'], '203.0.113.77')
        self.assertEqual(event['client_ip_source'], 'socket_peer')

    def test_three_active_uris_become_an_edl_candidate(self):
        client = self.app.test_client()
        options = self.request_options('198.51.100.52')

        for path in ('/probe-one', '/probe-two', '/probe-three'):
            response = client.get(path, **options)
            self.assertEqual(response.status_code, 404)

        event = self.events()[-1]
        self.assertEqual(event['session_active_uri_count'], 3)
        self.assertTrue(event['edl_candidate'])
        self.assertIn('three_or_more_active_uris', event['score_reasons'])

    def test_oversized_body_is_rejected_and_observed(self):
        client = self.app.test_client()
        options = self.request_options('198.51.100.53')
        original_limit = self.app.config['MAX_CONTENT_LENGTH']
        self.app.config['MAX_CONTENT_LENGTH'] = 16
        try:
            response = client.post('/owa/auth.owa', data=b'x' * 32, **options)
        finally:
            self.app.config['MAX_CONTENT_LENGTH'] = original_limit

        self.assertEqual(response.status_code, 413)
        event = self.events()[-1]
        self.assertEqual(event['src_ip'], '198.51.100.53')
        self.assertEqual(event['status_code'], 413)


if __name__ == '__main__':
    unittest.main()
