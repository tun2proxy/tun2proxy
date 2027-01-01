"""Integration tests for tun2proxy.

These tests are meant to run inside the `tests` container of tests/compose.yaml, which provides
SOCKS4, SOCKS5 and HTTP proxies, a DNS server and a web server that is only reachable through
the proxies. Each test starts tun2proxy, usually with `--setup`, which reconfigures the
container's routes and DNS, and fetches a page from the web server.
"""
import contextlib
import glob
import itertools
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import call, patch
from urllib.parse import urlsplit

import requests

EXPECTED_BODY = 'tun2proxy-test-ok'
WEB_PORT = 8080

# Host names served by the DNS server of the compose setup, by IP version.
HOSTS = {
    None: 'web.test',  # IPv4 and IPv6
    4: 'web4.test',  # IPv4 only
    6: 'web6.test',  # IPv6 only
}

PROXY_VARS = ['SOCKS4_PROXY', 'SOCKS5_PROXY', 'HTTP_PROXY_URL']
DNS_OPTIONS = ['virtual', 'over-tcp']


def get_tool_path():
    default = glob.glob(os.path.join(os.path.dirname(__file__), '..', 'target', '*', 'tun2proxy-bin'))
    default = default[0] if len(default) > 0 else 'tun2proxy-bin'
    return os.environ.get('TOOL_PATH', default)


def ipv6_enabled():
    return bool(int(os.environ.get('IPV6', 1)))


def test_cases():
    ip_options = [None, 4]
    if ipv6_enabled():
        ip_options.append(6)
    for ip_version, dns, proxy_var in itertools.product(ip_options, DNS_OPTIONS, PROXY_VARS):
        # SOCKS4 cannot carry IPv6 destination addresses. With virtual DNS, the host name is
        # passed to the proxy (SOCKS4a) instead, so only the over-tcp case is impossible.
        if proxy_var == 'SOCKS4_PROXY' and ip_version == 6 and dns == 'over-tcp':
            continue
        yield ip_version, dns, proxy_var


def fetch(ip_version, timeout=10.0):
    """Fetch the test page, retrying until tun2proxy is ready or the timeout expires."""
    session = requests.Session()
    # Ignore proxy settings from the environment: the request must go through the TUN device.
    session.trust_env = False
    url = 'http://%s:%d/' % (HOSTS[ip_version], WEB_PORT)
    deadline = time.monotonic() + timeout
    while True:
        try:
            response = session.get(url, timeout=5)
            response.raise_for_status()
            return response.text.strip()
        except requests.RequestException:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.5)


def run_script(script, *prefix):
    """Run a shell script, of which each command must succeed, and return its output.

    The prefix is a command that runs the shell, e.g. in another namespace.
    """
    return subprocess.run([*prefix, 'sh', '-ec', script], check=True, stdout=subprocess.PIPE, text=True, timeout=30,
                          cwd=os.path.dirname(os.path.abspath(__file__))).stdout


@contextlib.contextmanager
def network_namespace(name):
    """Enter a network namespace, which processes started in the meantime inherit, and leave it again."""
    with open('/proc/thread-self/ns/net') as previous, open('/run/netns/%s' % name) as entered:
        os.setns(entered, os.CLONE_NEWNET)
        try:
            yield
        finally:
            os.setns(previous, os.CLONE_NEWNET)


def stop(proc):
    if proc.poll() is not None:
        return
    # SIGINT lets tun2proxy restore the routes and DNS configuration before exiting.
    proc.send_signal(signal.SIGINT)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


class Tun2ProxyTest(unittest.TestCase):
    @staticmethod
    def _test(ip_version, dns, proxy_var, *additional):
        if ip_version == 6:
            additional += ('-6',)
        p = subprocess.Popen(
            [get_tool_path(), '--proxy', os.environ[proxy_var], '--setup', '-v', 'trace', '--dns', dns,
             '--dns-addr', os.environ['DNS_SERVER'], *additional])
        try:
            time.sleep(1)
            assert p.poll() is None, 'tun2proxy exited with code %s' % p.returncode
            assert fetch(ip_version) == EXPECTED_BODY
        finally:
            stop(p)

    def test_unshare_setup(self):
        """`--unshare --setup` must not fail with a routing loop error (#285).

        The fetch runs as the admin command inside the namespace created by `--unshare`, which
        has no route to anything but the TUN device. Proxy connections use sockets created in
        the original namespace.
        """
        with tempfile.TemporaryDirectory() as tmp:
            result = os.path.join(tmp, 'result')
            fetch_script = (
                'import sys, urllib.request\n'
                'body = urllib.request.urlopen("http://%s:%d/", timeout=10).read().decode().strip()\n'
                'open(sys.argv[1] + ".tmp", "w").write(body)\n'
            ) % (HOSTS[4], WEB_PORT)
            # The admin command runs in a new mount namespace, but shares the file system.
            admin_command = ['sh', '-c', '"$0" -c "$1" "$2" && mv "$2.tmp" "$2"', sys.executable, fetch_script, result]
            p = subprocess.Popen(
                [get_tool_path(), '--proxy', os.environ['SOCKS5_PROXY'], '--setup', '--unshare', '-v', 'trace',
                 '--dns', 'virtual', '--', *admin_command],
                # The process running in the new namespaces does not exit together with the
                # parent, so give them a process group of their own to clean up both.
                start_new_session=True)
            try:
                deadline = time.monotonic() + 30
                while not os.path.exists(result):
                    assert p.poll() is None, 'tun2proxy exited with code %s' % p.returncode
                    assert time.monotonic() < deadline, 'timed out waiting for the admin command'
                    time.sleep(0.5)
                with open(result) as f:
                    self.assertEqual(f.read(), EXPECTED_BODY)
            finally:
                stop(p)
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_tap_setup(self):
        """With `--tap --setup`, the traffic of the machine itself goes through a TAP device."""
        for ip_version in (4, 6) if ipv6_enabled() else (4,):
            with self.subTest(ip_version=ip_version):
                # With virtual DNS, even the web server that only supports IPv6 would be accessed over IPv4.
                self._test(ip_version, 'over-tcp', 'SOCKS5_PROXY', '--tap')

    def test_dhcp(self):
        """A host that is connected to the TAP device by a bridge can configure itself through DHCP.

        The host is a network namespace that is connected to nothing but the bridge. Hence, it
        can only fetch the page if it has obtained an address, a gateway and a DNS server.
        """
        self.addCleanup(run_script, 'ip netns del host; ip link del tap0; ip link del br0')
        run_script('''
            ip netns add host
            ip link add name br0 type bridge
            ip tuntap add name tap0 mode tap
            ip link add name veth0 type veth peer name eth0 netns host
            ip link set tap0 master br0 up
            ip link set veth0 master br0 up
            ip link set br0 up
        ''')
        p = subprocess.Popen(
            [get_tool_path(), '--proxy', os.environ['SOCKS5_PROXY'], '--tun', 'tap0', '--tap', '--dhcp', '-v', 'trace',
             '--dns', 'virtual'])
        self.addCleanup(stop, p)
        time.sleep(1)
        assert p.poll() is None, 'tun2proxy exited with code %s' % p.returncode
        body = run_script('''
            # The DHCP client writes the address of the DNS server to /etc/resolv.conf.
            mount -t tmpfs tmpfs /mnt
            touch /mnt/resolv.conf
            mount --bind /mnt/resolv.conf /etc/resolv.conf
            udhcpc -i eth0 -f -n -q >&2
            python3 -c 'import tests; print(tests.fetch(4))'
        ''', 'nsenter', '--net=/run/netns/host', 'unshare', '--mount')
        self.assertEqual(body.strip(), EXPECTED_BODY)

    def test_vsock(self):
        """A machine without a network interface can reach the proxy over vsock.

        The machine is a network namespace that has no interface but the TUN device. As vsock
        connections can cross network namespaces, socat can play the role of its host: outside of
        the namespace, it listens on vsock and forwards the connections to the proxy.
        """
        # Connections to CID 1, the local machine, need this module. The kernel does not load it
        # on demand if another vsock module is already loaded.
        run_script('modprobe vsock_loopback')
        self.addCleanup(run_script, 'ip netns del guest')
        run_script('ip netns add guest')
        for port, proxy_var in enumerate(PROXY_VARS, start=1080):
            proxy = urlsplit(os.environ[proxy_var]).netloc
            socat = subprocess.Popen(['socat', 'VSOCK-LISTEN:%d,fork' % port, 'TCP:%s' % proxy])
            self.addCleanup(stop, socat)
            for dns in DNS_OPTIONS:
                with self.subTest(proxy_var=proxy_var, dns=dns), network_namespace('guest'):
                    self._test(4, dns, proxy_var, '--proxy-vsock', '1:%d' % port)

    def test_generated_test_names_match_invoked_configuration(self):
        Tun2ProxyTest.add_tests()
        cases = list(test_cases())

        with patch.object(Tun2ProxyTest, '_test') as run_test:
            for ip_version, dns, proxy_var in cases:
                test_name = 'test_ipv%s_dns%s_proxy%s' % (ip_version, dns, proxy_var)
                self.assertTrue(hasattr(Tun2ProxyTest, test_name), test_name)
                getattr(self, test_name)()

        self.assertEqual(run_test.call_args_list, [call(*case) for case in cases])

    def test_backend_unreachable_without_proxy(self):
        """Ensure that the tests are meaningful: without tun2proxy, the web server is unreachable."""
        with self.assertRaises(requests.RequestException):
            fetch(4, timeout=0)

    @classmethod
    def add_tests(cls):
        def make_test(ip_version, dns, proxy_var):
            def test(self):
                return cls._test(ip_version, dns, proxy_var)

            return test

        for ip_version, dns, proxy_var in test_cases():
            setattr(cls, 'test_ipv%s_dns%s_proxy%s' % (ip_version, dns, proxy_var),
                    make_test(ip_version, dns, proxy_var))


def github_step_summary_path():
    """Return the path of the job summary file if running in GitHub Actions, otherwise None."""
    if os.environ.get('GITHUB_ACTIONS') != 'true':
        return None
    return os.environ.get('GITHUB_STEP_SUMMARY') or None


class OutcomeRecordingResult(unittest.TextTestResult):
    """Text test result that additionally records whether each test passed, or why it was skipped."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.outcomes = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.outcomes.append((test, True))

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.outcomes.append((test, False))

    def addError(self, test, err):
        super().addError(test, err)
        self.outcomes.append((test, False))

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        # A test with a failed subtest is not reported by any of the above methods.
        if err is not None:
            self.outcomes.append((subtest, False))

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.outcomes.append((test, reason))


def write_step_summary(path, title, outcomes):
    """Append a table with the outcome of each test to the GitHub Actions job summary."""
    passed = sum(1 for _, ok in outcomes if ok is True)
    tested = sum(1 for _, ok in outcomes if isinstance(ok, bool))
    lines = [
        '### %s: %d of %d passed' % (title, passed, tested),
        '',
        '| Test | Result |',
        '| --- | :---: |',
    ]
    for test, ok in outcomes:
        # Errors outside of a test method (e.g. in setUpClass) are not reported as a TestCase.
        name = test.id().rpartition('.')[2] if isinstance(test, unittest.TestCase) else str(test)
        lines.append('| `%s` | %s |' % (name, {True: '✅', False: '❌'}.get(ok, 'skipped: %s' % ok)))
    with open(path, 'a', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n\n')


class TestRunner(unittest.TextTestRunner):
    """Text test runner that also writes a job summary when running in GitHub Actions."""
    resultclass = OutcomeRecordingResult
    summary_title = 'Integration tests'

    def run(self, test):
        result = super().run(test)
        path = github_step_summary_path()
        if path is not None:
            write_step_summary(path, self.summary_title, result.outcomes)
        return result


if __name__ == '__main__':
    Tun2ProxyTest.add_tests()
    unittest.main(testRunner=TestRunner)
