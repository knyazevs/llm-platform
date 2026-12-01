"""Offline CLI privacy regression; requires cargo build --bins."""
import json
import os
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
CLI = pathlib.Path(os.environ.get('LLM_TEST_BIN_DIR',ROOT / 'target' / 'debug')) / ('llm.exe' if os.name == 'nt' else 'llm')


def main():
    with tempfile.TemporaryDirectory() as d:
        home = pathlib.Path(d) / 'not-created'
        secret = 'never-export-this-test-value'
        env = dict(os.environ, LLM_CLI_HOME=str(home), HTTP_PROXY=f'http://user:{secret}@127.0.0.1:9', LC_ALL='bad:secret')
        raw = subprocess.check_output([str(CLI), 'diagnostics'], env=env, text=True, timeout=15)
        preview = json.loads(raw)
        assert secret not in raw and 'bad:secret' not in raw
        assert not home.exists(), 'diagnostics must not create identity or config'
        assert set(preview) == {'report', 'quality'}
        r = preview['report']
        assert set(r) == {'version', 'os', 'arch', 'timezone', 'locale', 'proxy_env_present', 'vpn_interface_hint'}
        assert r['proxy_env_present'] is True
        assert r['vpn_interface_hint'] in (True, False, None)
        print('PASS: offline diagnostics, field allowlist, proxy secret redaction, no identity writes')


if __name__ == '__main__':
    main()
